#!/usr/bin/env bash
# Proves, offline, that the scanner finds things with the real nuclei, under the limits it has in
# production (no root, no capabilities, read-only): an empty report from a scanner that detects
# nothing looks exactly like a clean one.
#   tools/smoke.sh <scanner image>
# Throwaway targets on an internal network: nginx serving a .git/config, and Grafana 8.3.0
# (CVE-2021-43798, an unsafe raw request: the kind that breaks when the Host header is forced).
set -euo pipefail
IMAGE=${1:?usage: smoke.sh <scanner image>}
N=valida-smoke-$$ D=$(mktemp -d)
cleanup() { docker ps -aq --filter "name=$N" | xargs -r docker rm -f >/dev/null 2>&1 || true; docker network rm "$N" >/dev/null 2>&1 || true; rm -rf "$D"; }
trap cleanup EXIT
arch=$(docker version -f '{{.Server.Arch}}')
CGO_ENABLED=0 GOOS=linux GOARCH=$arch go test -c -o "$D/scan.test" ./internal/scan
docker network create --internal "$N" >/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=web -keyout "$D/k.pem" -out "$D/c.pem" 2>/dev/null
mkdir -p "$D/srv/.git"; echo ok > "$D/srv/index.html"; printf '[core]\n\trepositoryformatversion = 0\n' > "$D/srv/.git/config"
chmod -R a+rX "$D"
cat > "$D/web.conf" <<'C'
log_format m "$status $host";
server { listen 8080 default_server; return 421; access_log /dev/stdout m; }
server { listen 8080; server_name web.test; root /srv; access_log /dev/stdout m; }
server { listen 8443 ssl; ssl_certificate /pem/c.pem; ssl_certificate_key /pem/k.pem; root /srv; access_log /dev/stdout m; }
C
web() { docker run -d --name "$N-$1" --network "$N" -v "$D/srv:/srv:ro" -v "$D/web.conf:/etc/nginx/conf.d/default.conf:ro" -v "$D:/pem:ro" nginx:alpine >/dev/null; }
web web; web half
# an app that sends everybody to an IP number: nuclei must not go there
web trap
trap_ip=$(docker inspect "$N-trap" --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}')
mkdir "$D/hop"; echo "server { listen 8080; location / { return 302 http://$trap_ip:8080\$request_uri; } }" > "$D/hop/default.conf"
docker run -d --name "$N-hop" --network "$N" -v "$D/hop:/etc/nginx/conf.d:ro" nginx:alpine >/dev/null
docker run -d --name "$N-grafana" --network "$N" grafana/grafana:8.3.0 >/dev/null
for _ in $(seq 1 60); do grep -q 'HTTP Server Listen' <(docker logs "$N-grafana" 2>&1) && break; sleep 1; done
round() { # name, url|address|expected|template
  docker run --rm --name "$N-scan-$1" --network "$N" --read-only --tmpfs /tmp:size=256m,mode=1777 --user 65534:65534 --cap-drop ALL \
    --security-opt no-new-privileges -m 2g -v "$D/scan.test:/scan.test:ro" -e SMOKE="$2" \
    --entrypoint /scan.test "$IMAGE" -test.run TestRealNuclei -test.v > "$D/$1.out" 2>&1 || { echo "FAILED  $1"; touch "$D/failed"; }
  grep -E 'valid=|want' "$D/$1.out" || tail -5 "$D/$1.out"
}
round http "http://web.test:8080|$N-web:8080|valid|git-config" &
round https "https://web.test|$N-web:8080|valid|git-config" &
wait
round tls "https://web.test|tls:$N-web:8443|valid|git-config" &
round raw "https://grafana.test|$N-grafana:3000|valid|CVE-2021-43798" &
wait
round hop "http://hop.test:8080|$N-hop:8080|valid|" &
round wrong "http://web.test:8080|nobody.test:8080|address|" &
{ sleep 25; docker kill "$N-half" >/dev/null; } &
round half "http://web.test:8080|$N-half:8080|brake_failing|git-config" &
wait
trapped=$(docker logs "$N-trap" 2>/dev/null | grep -cE '^[0-9]{3} ' || true)
echo "requests that left for another address: $trapped"; [ "$trapped" = 0 ] || touch "$D/failed"
echo "what web answered:"; docker logs "$N-web" 2>/dev/null | awk '$1 ~ /^[0-9]+$/ {print $1, $2}' | sort | uniq -c | sort -rn | head -12
[ ! -e "$D/failed" ]
