// ============================================================
// 02_knowledge.cypher : the knowledge base
//   1. image rules  : image repo -> NVD products + role   (used by 03_derive)
//   2. patch rules  : the R / N / P rules + cf            (used by 04_infer)
//   3. attack stages: ATT&CK techniques per stage          (used by R6 / R8)
// ============================================================

// ---- 1. image rules ------------------------------------------------------
// pattern is a FULL match regex on the normalized repo (03_derive makes it):
//   ghcr.io/twin/gatus:latest -> twin/gatus   postgres:17-alpine -> postgres
//   redis@sha256:... -> redis                 library/redis -> redis
// first matching rule (lowest ord) wins
// products = [] means "known image, not in NVD", so 03_derive wont try to guess one
//   (without that, dxflrs/garage would get guessed as phpbb:garage, a phpbb plugin)
UNWIND [
  // proxies
  {id:'IR_traefik',    p:'(.*/)?traefik',                                   products:['traefik:traefik'],            role:'proxy'},
  {id:'IR_npm',        p:'.*/nginx-proxy-manager',                           products:['jc21:nginx_proxy_manager'],   role:'proxy'},
  {id:'IR_caddy',      p:'(.*/)?caddy',                                     products:['caddyserver:caddy'],          role:'proxy'},
  {id:'IR_haproxy',    p:'(.*/)?haproxy',                                   products:['haproxy:haproxy'],            role:'proxy'},
  {id:'IR_nginx',      p:'(.*/)?nginx(-unprivileged)?',                     products:['f5:nginx'],                   role:'app'},
  // identity
  {id:'IR_kanidm',     p:'kanidm/server',                                   products:[],                             role:'idp'},
  {id:'IR_authelia',   p:'authelia/authelia',                               products:['authelia:authelia'],          role:'idp'},
  {id:'IR_authentik',  p:'goauthentik/server|.*/authentik.*',               products:['goauthentik:authentik'],      role:'idp'},
  {id:'IR_keycloak',   p:'.*keycloak.*',                                    products:['redhat:keycloak'],            role:'idp'},
  {id:'IR_oauth2',     p:'.*oauth2-proxy',                                  products:['oauth2_proxy_project:oauth2_proxy'], role:'idp'},
  {id:'IR_vaultwarden',p:'vaultwarden/server',                              products:['dani-garcia:vaultwarden'],    role:'idp'},
  // management / monitoring
  {id:'IR_portainer',  p:'portainer/portainer(-ce|-ee)?',                   products:['portainer:portainer'],        role:'mgmt'},
  {id:'IR_ntopng',     p:'ntop/ntopng',                                     products:['ntop:ntopng'],                role:'mgmt'},
  {id:'IR_grafana',    p:'grafana/grafana(-oss|-enterprise)?',              products:['grafana:grafana'],            role:'mgmt'},
  {id:'IR_kuma',       p:'louislam/uptime-kuma',                            products:['uptime.kuma:uptime_kuma'],    role:'mgmt'},
  {id:'IR_netdata',    p:'netdata/netdata',                                 products:['netdata:netdata'],            role:'mgmt'},
  {id:'IR_dozzle',     p:'amir20/dozzle',                                   products:['amirraminfar:dozzle'],        role:'mgmt'},
  {id:'IR_watchtower', p:'containrrr/watchtower',                           products:['watchtower:watchtower'],      role:'mgmt'},
  {id:'IR_gatus',      p:'twin/gatus',                                      products:[],                             role:'mgmt'},
  // databases / caches / queues
  {id:'IR_postgres',   p:'postgres|postgis/postgis|pgvector/pgvector|timescale/timescaledb.*|bitnami/postgresql|ankane/pgvector|tensorchord/pgvecto-rs',
                                                                            products:['postgresql:postgresql'],      role:'db'},
  {id:'IR_mysql',      p:'mysql|bitnami/mysql',                             products:['oracle:mysql'],               role:'db'},
  {id:'IR_mariadb',    p:'mariadb|bitnami/mariadb|linuxserver/mariadb',     products:['mariadb:mariadb'],            role:'db'},
  {id:'IR_redis',      p:'redis|bitnami/redis|redis/redis-stack.*',         products:['redis:redis'],                role:'db'},
  {id:'IR_valkey',     p:'valkey/valkey|bitnami/valkey',                    products:['lfprojects:valkey'],          role:'db'},
  {id:'IR_mongo',      p:'mongo|bitnami/mongodb',                           products:['mongodb:mongodb'],            role:'db'},
  {id:'IR_memcached',  p:'memcached|bitnami/memcached',                     products:['memcached:memcached'],        role:'db'},
  {id:'IR_elastic',    p:'(.*/)?elasticsearch',                             products:['elastic:elasticsearch'],      role:'db'},
  {id:'IR_clickhouse', p:'clickhouse/clickhouse-server',                    products:['clickhouse:clickhouse'],      role:'db'},
  {id:'IR_influx',     p:'influxdb',                                        products:['influxdata:influxdb'],        role:'db'},
  {id:'IR_rabbitmq',   p:'rabbitmq|bitnami/rabbitmq',                       products:['pivotal_software:rabbitmq'],  role:'db'},
  // dns
  {id:'IR_coredns',    p:'coredns/coredns',                                 products:['coredns.io:coredns'],         role:'dns'},
  {id:'IR_pihole',     p:'pihole/pihole',                                   products:['pi-hole:pi-hole'],            role:'dns'},
  {id:'IR_adguard',    p:'adguard/adguardhome',                             products:['adguard:adguardhome'],        role:'dns'},
  {id:'IR_unbound',    p:'.*unbound.*',                                     products:['nlnetlabs:unbound'],          role:'dns'},
  // storage
  {id:'IR_minio',      p:'minio/minio',                                     products:['minio:minio'],                role:'storage'},
  {id:'IR_garage',     p:'dxflrs/garage',                                   products:[],                             role:'storage'},
  {id:'IR_dufs',       p:'sigoden/dufs',                                    products:[],                             role:'storage'},
  {id:'IR_filebrowser',p:'filebrowser/filebrowser',                         products:['filebrowser:filebrowser'],    role:'storage'},
  // apps
  {id:'IR_nextcloud',  p:'nextcloud|linuxserver/nextcloud',                 products:['nextcloud:nextcloud_server', 'nextcloud:nextcloud'], role:'app'},
  {id:'IR_hedgedoc',   p:'hedgedoc/hedgedoc|linuxserver/hedgedoc',          products:['hedgedoc:hedgedoc'],          role:'app'},
  {id:'IR_syncthing',  p:'syncthing/syncthing|linuxserver/syncthing',       products:['syncthing:syncthing'],        role:'app'},
  {id:'IR_gitea',      p:'gitea/gitea',                                     products:['gitea:gitea'],                role:'app'},
  {id:'IR_forgejo',    p:'.*forgejo.*',                                     products:['forgejo:forgejo'],            role:'app'},
  {id:'IR_gitlab',     p:'gitlab/gitlab-(ce|ee)',                           products:['gitlab:gitlab'],              role:'app'},
  {id:'IR_jellyfin',   p:'jellyfin/jellyfin|linuxserver/jellyfin',          products:['jellyfin:jellyfin'],          role:'app'},
  {id:'IR_immich',     p:'.*/immich-server',                                products:['futo:immich'],                role:'app'},
  {id:'IR_wordpress',  p:'wordpress',                                       products:['wordpress:wordpress'],        role:'app'},
  {id:'IR_n8n',        p:'.*n8n.*',                                         products:['n8n:n8n'],                    role:'app'},
  {id:'IR_codeserver', p:'codercom/code-server|linuxserver/code-server',     products:['coder:code-server'],          role:'app'},
  {id:'IR_spicedb',    p:'authzed/spicedb',                                 products:['authzed:spicedb'],            role:'app'},
  {id:'IR_cube',       p:'cubejs/cube|formbricks/cube',                     products:['cube:cube.js'],               role:'app'},
  {id:'IR_affine',     p:'toeverything/affine.*',                           products:['affine:affine'],              role:'app'},
  {id:'IR_searxng',    p:'searxng/searxng',                                 products:[],                             role:'app'},
  {id:'IR_formbricks', p:'formbricks/(formbricks|hub)',                     products:[],                             role:'app'},
  // container runtime (fake repos made by 01_load from host.docker)
  {id:'IR_docker',     p:'runtime/docker',                                  products:['docker:docker', 'mobyproject:moby'], role:'runtime'},
  {id:'IR_containerd', p:'runtime/containerd',                              products:['linuxfoundation:containerd'], role:'runtime'},
  {id:'IR_runc',       p:'runtime/runc',                                    products:['linuxfoundation:runc'],       role:'runtime'}
] AS r
WITH collect(r) AS rs
UNWIND range(0, size(rs) - 1) AS i
CREATE (:ImageRule {id: rs[i].id, ord: i, pattern: rs[i].p, products: rs[i].products, role: rs[i].role});

// ---- 2. patch rules -----------------------------------------------------
// cf   = certainty factor this rule adds, -1..1 (negative = evidence AGAINST)
// ord  = position in the "why" chain
// kind = 'evidence' (combined with MYCIN) or 'premise'
//        a premise rule doesnt vote, it scales EVERY other rule by (1 + cf)
//        = how sure we are the CVE even applies to this component
// the IF part of each rule lives in 04_infer.cypher under the same id
UNWIND [
  {id:'R4_EXPOSED',          cf: 0.6, ord:10, why:'internet-facing'},
  {id:'R5_PREAUTH',          cf: 0.4, ord:15, why:'no auth, no user click'},
  {id:'R2_CRITICAL',         cf: 0.5, ord:20, why:'CVSS >= 9'},
  {id:'R3_HIGH',             cf: 0.3, ord:20, why:'CVSS 7-8.9'},
  {id:'R1_KEV',              cf: 0.8, ord:30, why:'in KEV'},
  {id:'R6_INITIAL_ACCESS',   cf: 0.5, ord:40, why:'maps to initial access'},
  {id:'R8_ESCAPE',           cf: 0.5, ord:45, why:'container escape / privesc in the runtime'},
  {id:'R7_CROWN_JEWEL',      cf: 0.4, ord:50, why:'holds the keys (proxy/SSO/mgmt)'},
  {id:'R9_HOST_ROOT',        cf: 0.3, ord:55, why:'root on the host (docker.sock / privileged / host pid)'},
  {id:'N1_LOCAL_ONLY',       cf:-0.5, ord:60, why:'needs local/physical access'},
  {id:'N2_BEHIND_SSO',       cf:-0.4, ord:61, why:'pre-auth bug but every route to it has an auth middleware'},
  {id:'N3_PROBABLY_PATCHED', cf:-0.7, ord:62, why:'published 180d+ before the image was built', kind:'premise'},
  {id:'N4_DOS_ONLY',         cf:-0.3, ord:63, why:'DoS only'},
  {id:'N5_LOW_SCORE',        cf:-0.5, ord:64, why:'CVSS < 4'},
  {id:'N6_INTERNAL_ONLY',    cf:-0.6, ord:65, why:'only reachable from other containers / localhost'},
  {id:'N7_VPN_ONLY',         cf:-0.3, ord:66, why:'only reachable over VPN'},
  {id:'P1_GUESSED_PRODUCT',  cf:-0.5, ord:67, why:'product was only guessed from the image name', kind:'premise'}
] AS r
CREATE (:SmartRule {id: r.id, cf: r.cf, ord: r.ord, why: r.why, kind: coalesce(r.kind, 'evidence')});

// ---- 3. attack stages ---------------------------------------------------
// the graph has no TA00xx tactics (its "Tactic" nodes are technique ids), so typed in by hand
UNWIND [
  {name:'Initial Access',   techniques:['T1078','T1133','T1189','T1190','T1195','T1199','T1200','T1566','T1659']},
  {name:'Escape / PrivEsc', techniques:['T1611','T1068','T1548','T1055','T1134']}
] AS s
CREATE (:SmartStage {name: s.name, techniques: s.techniques});
