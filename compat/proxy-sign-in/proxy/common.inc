# Included by every proxy's .conf after its auth_param lines.
http_port 3128
pid_filename none
cache deny all
buffered_logs off
# The client's source port shows which TCP connection carried each CONNECT: the legs of one sign-in share it.
logformat signin %ts.%03tu port=%>p status=%>Hs method=%rm url=%ru user=%un

acl CONNECT method CONNECT
# The target's port, and only the harness network (UltraTon sends the validated IP, not the name).
acl target_port port 8443
acl harness_net dst 10.213.47.0/24
acl signed_in proxy_auth REQUIRED

http_access deny !CONNECT
http_access deny !target_port
http_access deny !harness_net
http_access allow signed_in
http_access deny all

