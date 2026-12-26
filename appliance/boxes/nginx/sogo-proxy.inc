# Géré par Spambuntu : ne pas modifier. Transmission à SOGo, commune à toutes ses adresses.
# Chaque « location » qui l'inclut DOIT aussi fixer x-webobjects-remote-user et x-webobjects-auth-type.
proxy_pass http://127.0.0.1:20000;
proxy_http_version 1.1;
proxy_redirect off;
proxy_read_timeout 360s;
proxy_buffer_size 16k;
proxy_buffers 8 16k;
proxy_set_header Host $host;
proxy_set_header X-Real-IP $remote_addr;
proxy_set_header X-Forwarded-For $remote_addr;
proxy_set_header x-webobjects-server-protocol HTTP/1.0;
proxy_set_header x-webobjects-remote-host $remote_addr;
proxy_set_header x-webobjects-server-name $host;
proxy_set_header x-webobjects-server-port $server_port;
proxy_set_header x-webobjects-server-url https://$host;
