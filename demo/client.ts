import { UltraTonClient } from '../src/http-client.ts';

// Configure once: these defaults apply to every request (a request can still override any of them).
const client = new UltraTonClient({
  baseUrl: 'http://localhost:3000', // request paths are relative to it and can never escape it
  maxBodySize: 1024 * 1024 * 5,     // 5MB absolute limit
  timeoutMs: 2000,                  // 2-second strict complete cycle timeout
  maxRedirects: 3,                  // Cap on redirect hops
  permitReservedIps: true           // REQUIRED: Allow testing against localhost server
});

/** One hostile endpoint: what to announce, the request, what a request that gets through means, and what each error means. */
interface Attack {
  start: string;
  request: () => Promise<unknown>;
  bypassed: string;
  verdict: (error: any) => string[];
}

const unexpected = (error: any): string[] => [`⚠️ UNEXPECTED ERROR BEHAVIOR: ${error.name} - ${error.message}\n`];

const ATTACKS: Attack[] = [
  // 1. OOM Attack Test
  {
    start: 'Testing: [GET] /attack/oom (Validating maxBodySize kill switch)',
    request: () => client.get('/attack/oom'),
    bypassed: '❌ FAIL: OOM Test returned a full response. Memory shield bypassed!',
    verdict: (error) => error.name === 'UltraTonMemoryError' || (error.message && error.message.includes('size'))
      ? [`✅ PASS: Blocked OOM Attack. Engine threw: ${error.message}\n`]
      : unexpected(error),
  },
  // 2. Slowloris / Tarpit Test
  {
    start: 'Testing: [GET] /attack/slowloris (Validating strict timeout sockets)',
    request: () => client.get('/attack/slowloris'),
    bypassed: '❌ FAIL: Slowloris connection stayed alive past timeout boundary!',
    // Expected to time out and return UltraTonNetworkTimeoutError
    verdict: (error) => (error.name && error.name.includes('Timeout')) || (error.message && error.message.toLowerCase().includes('timeout'))
      ? [`✅ PASS: Blocked Slowloris Tarpit. Engine threw: ${error.message}\n`]
      : unexpected(error),
  },
  // 3. Infinite Redirect Loop Test
  {
    start: 'Testing: [GET] /attack/redirect-loop (Validating MAX_REDIRECTS_CEILING)',
    request: () => client.get('/attack/redirect-loop'),
    bypassed: '❌ FAIL: Escaped redirect boundary and completed request!',
    // Expected to fail with UltraTonRedirectError
    verdict: (error) => error.name === 'UltraTonRedirectError' || (error.message && error.message.includes('redirect'))
      ? [`✅ PASS: Blocked Infinite Redirect. Engine threw: ${error.message}\n`]
      : unexpected(error),
  },
  // 4. SSRF & Cross-Domain Credential Leak Test
  {
    start: 'Testing: [GET] /attack/ssrf-initial (Validating Authorization header stripping)',
    request: () => client.get('/attack/ssrf-initial', { headers: { 'Authorization': 'Bearer SUPER_SECRET_ENTERPRISE_TOKEN' } }),
    bypassed: '❌ FAIL: SSRF trap completed without error!',
    verdict: (error) => {
      // Node.js 20+ aggregates IPv4 and IPv6 connection failures into an AggregateError with an empty message
      const errorMsg = error.message || (error.errors ? error.errors.map((e: any) => e.message).join(', ') : '');
      if (!errorMsg.includes('ECONNREFUSED') && error.name !== 'SecureHttpError') return [`⚠️ UNEXPECTED ERROR BEHAVIOR: ${error.stack}\n`];
      return [
        `✅ PASS: SSRF redirect intercepted. Engine bubbled: ${error.name} - ${errorMsg}\n`,
        `👉 Check server logs to ensure the 'Authorization' header was safely stripped!\n`,
      ];
    },
  },
];

/** Sends one attack; a request that gets through is a failure, an error is judged by the attack's verdict. */
async function attempt(attack: Attack): Promise<void> {
  console.log(attack.start);
  try {
    await attack.request();
    console.error(attack.bypassed);
  } catch (error: any) {
    attack.verdict(error).forEach((line) => console.log(line));
  }
}

async function runTests() {
  console.log('🛡️ Starting UltraTon Hostile Environment Tests...\n');
  for (const attack of ATTACKS) await attempt(attack);
  console.log('🏁 All hostile integrations tested.');
}

runTests()
  .catch(err => {
    console.error('Fatal Runner Exception:', err);
  })
  .finally(() => client.close()); // releases the client's pooled sockets
