# lbproxy – mini reverse proxy és load balancer WAF-szűréssel

**Tárgy:** Linux Programozás (VIAUJV57) - házi feladat
**Hallgató:** Fogti István HN4DTH - egyéni munka
**Demóvideó:** DEMO_lbrproxy.mp4

## Összefoglaló

A forráskód egy egy HTTP/1.0 alapú reverse proxy C-ben, Linuxra, amely több backend webszerver esetén round-robin 
algoritmussal oszlatja szét a terhelést:

- **Kiszolgálás:** TCP/IPv4, kapcsolatonként egy `fork`-olt gyerekfolyamat. A szülő csak fogad, ellenőriz, fork-ol és takarít (`SIGCHLD` + `waitpid`).
- **Load balancing:** round robin a parancssorban megadott backendek között, passzív health checkkel. Ha egyik backend sem érhető el, a válasz `503`.
- **Továbbítás:** a kérés verziója `HTTP/1.0`-ra íródik át, és a kérés-sor után bekerül az `X-Forwarded-For` fejléc. Az adatok `poll`-lal mennek mindkét irányba, bizonyos tétlenségi idő után (`idle_timeout`) a kapcsolat megszakad.
- **WAF:** Kártékony minták ellenőrzése a kérésben (egyszer URL-dekódolva) és a fejlécblokkra. Találat esetén `403`.
- **DDoS-védelem:** IP-nkénti fix ablakos rate limit.
- **Naplózás:** `syslog`, kérésenként egy SIEM-barát `kulcs=érték` sor. Előtérben a naplósorok a standard hibakimenetre is kikerülnek.
- **Üzemeltetés:** `-f` előtér és `-d` daemon mód, jogosultságleadás a `bind` után (`initgroups`, `setgid`, `setuid`, majd ellenőrzés), rendezett leállás `SIGTERM`/`SIGINT`-re.

A forrás egyetlen fájl: [lbproxy.c](lbproxy.c).

## Fordítás és futtatás

```
make
./lbproxy 8080 127.0.0.1:9001 127.0.0.1:9002
sudo ./lbproxy -f -c ./lbproxy.conf 8080 127.0.0.1:9001 127.0.0.1:9002
sudo ./lbproxy -d -c /abs/ut/lbproxy.conf 8080 127.0.0.1:9001 127.0.0.1:9002
```

A példa konfiguráció ([lbproxy.conf](lbproxy.conf)) minden kulcsot az alapértékével tartalmaz. A `bind` után a `nobody`/`nogroup` felhasználóra vált, és a `/var/log/lbproxy.log` fájlba naplóz. Ezért rootként kell indítani: nem rootként a váltás elmarad, a naplófájl pedig nem nyitható meg.

Backendnek bármely HTTP-szerver megfelel, például:

```
mkdir -p tmp/b1 tmp/b2 && echo backend1 >tmp/b1/index.html && echo backend2 >tmp/b2/index.html
python3 -m http.server 9001 --bind 127.0.0.1 --directory tmp/b1
python3 -m http.server 9002 --bind 127.0.0.1 --directory tmp/b2
curl 127.0.0.1:8080/            # felváltva backend1 / backend2
```

## A demo futtatása

A backend szerverek elindítása:
```
python3 tmp/backend.py 9001 --directory tmp/b1 --name backend1
python3 tmp/backend.py 9002 --directory tmp/b2 --name backend2
```

Load balancing / config és a jogosultságok eldobása nélkül: 
```
./lbproxy 8080 127.0.0.1:9001 127.0.0.1:9002
curl 127.0.0.1:8080/
sudo fuser -v 8080/tcp
```

Load balancing config beolvasással és a jogosultságok eldobása:
```
sudo ./lbproxy -f -c ./lbproxy.conf 8080 127.0.0.1:9001 127.0.0.1:9002
curl 127.0.0.1:8080/
sudo fuser -v 8080/tcp
sudo cat /var/log/lbproxy.log
```

POST kérések:
```
curl -d 'message=hello' 127.0.0.1:8080/submit
curl -H 'Content-Type: application/json' -d '{"message":"hello"}' 127.0.0.1:8080/submit
curl 127.0.0.1:8080/messages
```

WAF szabályok (path traversal) tesztelése URL enkódolással és anélkül:
```
curl -i --path-as-is 'http://127.0.0.1:8080/../../etc/passwd'
curl -i 'http://127.0.0.1:8080/%2e%2e%2f%2e%2e%2fetc/passwd'
```

DDoS védekezés tesztelése (rate limiting):
```
for i in $(seq 1 60); do curl -s -o /dev/null -w "$i: %{http_code}\n" http://127.0.0.1:8080/; done
```

## Fájlok

| Fájl | Tartalom |
|---|---|
| `lbproxy.c` | a teljes C forrás |
| `Makefile` | `gcc -Wall -Wextra -O2 -g`; `make check` futtatja a teszteket |
| `lbproxy.conf` | példa konfiguráció |
| `tmp/` | példa konfiguráció |


## Működés

```
                  ┌────────────── szülőfolyamat ──────────────┐
 kliens ──TCP──▶  │ accept → globális limit → IP-limit → fork │
                  │ SIGCHLD: gyerekek aratása (waitpid)       │
                  └──────┬────────────────────────────────────┘
                         │ fork (kapcsolatonként 1 gyerek)
                  ┌──────▼──────── gyerekfolyamat ────────────┐
                  │ 1. fejléc beolvasása (poll, időkorláttal) │      ┌─ backend 1
                  │ 2. WAF-ellenőrzés (beégetett szabály)     │ ───▶ ├─ backend 2
                  │ 3. backend választás (round robin)        │      └─ backend N
                  │ 4. kétirányú továbbítás (poll)            │
                  └──────┬────────────────────────────────────┘
                         ▼
        közös memória (mmap) + POSIX szemafor:
        round robin index, a backendek állapota
```
