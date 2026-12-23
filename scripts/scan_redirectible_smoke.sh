#!/usr/bin/env bash
set -euo pipefail

# Requires Redirectible, the four Python Academy services (8181–8184), the
# Node.js (8185), Java 21 (8186), ASP.NET Core (8187) and Spring Boot (8188)
# sidecars on localhost.
# This is an optional external-tool smoke profile, not part of Academy runtime code.

mkdir -p reports

redirectible scan \
  'http://localhost:8181/redirect/raw?url=%2Fdashboard' \
  --param url --trusted-base 'http://localhost:8181' --canary local \
  --authorized --out reports/01-basic-location

redirectible scan \
  'http://localhost:8181/account/continue?url=http%3A%2F%2Flocalhost%3A8181%40localhost%3A8183%2Fcollect' \
  --param url --trusted-base 'http://localhost:8181' --canary local \
  --authorized --out reports/02-prefix-userinfo

redirectible scan \
  'http://localhost:8181/partners/open?url=http%3A%2F%2Fevil%E3%80%82localhost%3A8183%2Fcollect' \
  --param url --trusted-base 'http://localhost:8181' --canary local \
  --authorized --browser --out reports/03-unicode-dot-browser

redirectible scan \
  'http://localhost:8182/authorize?client_id=academy-client&mode=vulnerable&redirect_uri=http%3A%2F%2Flocalhost%3A8181%2Foauth%2Fcallback' \
  --param redirect_uri --trusted-base 'http://localhost:8181' --canary local \
  --authorized --out reports/04-oauth-redirect-uri

redirectible scan \
  'http://localhost:8182/logout?client_id=academy-client&post_logout_redirect_uri=http%3A%2F%2Flocalhost%3A8181%2Fsigned-out&id_token_hint=ACADEMY-LOGOUT-HINT-NOT-A-REAL-TOKEN' \
  --param post_logout_redirect_uri --trusted-base 'http://localhost:8181' --canary local \
  --authorized --out reports/05-oidc-post-logout-redirect-uri

redirectible scan \
  'http://localhost:8181/framework/python/host-only?next=http%3A%2F%2Flocalhost%3A8183%2Fcollect%3Fcase%3Dpython-urlsplit-port' \
  --param next --trusted-base 'http://localhost:8181' --canary local \
  --authorized --out reports/06-python-urlsplit-host-only

redirectible scan \
  'http://localhost:8181/framework/python/urljoin?next=%2F%2Flocalhost%3A8183%2Fcollect%3Fcase%3Dpython-urljoin-network-path' \
  --param next --trusted-base 'http://localhost:8181' --canary local \
  --authorized --out reports/07-python-urljoin-network-path


redirectible scan \
  'http://localhost:8185/framework/node/legacy-triple-slash?next=http%3A%2F%2F%2Flocalhost%3A8183%2Fcollect%3Fcase%3Dnode-triple' \
  --param next --trusted-base 'http://localhost:8185' --canary local \
  --authorized --browser --out reports/08-node-legacy-triple-slash

redirectible scan \
  'http://localhost:8185/framework/node/legacy-quad-slash?next=http%3A%2F%2F%2F%2Flocalhost%3A8183%2Fcollect%3Fcase%3Dnode-quad' \
  --param next --trusted-base 'http://localhost:8185' --canary local \
  --authorized --browser --out reports/09-node-legacy-quad-slash

redirectible scan \
  'http://localhost:8185/framework/node/whatwg-triple-safe?next=http%3A%2F%2F%2Flocalhost%3A8183%2Fcollect%3Fcase%3Dnode-safe-triple' \
  --param next --trusted-base 'http://localhost:8185' --canary local \
  --authorized --out reports/10-node-whatwg-triple-safe

redirectible scan \
  'http://localhost:8185/framework/node/whatwg-quad-safe?next=http%3A%2F%2F%2F%2Flocalhost%3A8183%2Fcollect%3Fcase%3Dnode-safe-quad' \
  --param next --trusted-base 'http://localhost:8185' --canary local \
  --authorized --out reports/11-node-whatwg-quad-safe

redirectible scan \
  'http://localhost:8186/framework/java/uri-host-only?next=http%3A%2F%2Flocalhost%3A8183%2Fcollect%3Fcase%3Djava-host-port' \
  --param next --trusted-base 'http://localhost:8186' --canary local \
  --authorized --out reports/12-java-uri-host-only

redirectible scan \
  'http://localhost:8186/framework/java/uri-resolve?next=%2F%2Flocalhost%3A8183%2Fcollect%3Fcase%3Djava-uri-resolve' \
  --param next --trusted-base 'http://localhost:8186' --canary local \
  --authorized --out reports/13-java-uri-resolve-network-path

redirectible scan \
  'http://localhost:8186/framework/java/exact-origin-safe?next=http%3A%2F%2Flocalhost%3A8183%2Fcollect' \
  --param next --trusted-base 'http://localhost:8186' --canary local \
  --authorized --out reports/14-java-exact-origin-safe

redirectible scan \
  'http://localhost:8186/framework/java/relative-safe?next=%2F%2Flocalhost%3A8183%2Fcollect' \
  --param next --trusted-base 'http://localhost:8186' --canary local \
  --authorized --out reports/15-java-relative-safe

printf '\nReports written under ./reports\n'


redirectible scan \
  'http://localhost:8187/framework/aspnet/host-only?next=http%3A%2F%2Flocalhost%3A8183%2Fcollect%3Fcase%3Daspnet-host-port' \
  --param next --trusted-base 'http://localhost:8187' --canary local \
  --authorized --out reports/16-aspnet-host-only

redirectible scan \
  'http://localhost:8187/framework/aspnet/relative-prefix?next=%2F%2Flocalhost%3A8183%2Fcollect%3Fcase%3Daspnet-network-path' \
  --param next --trusted-base 'http://localhost:8187' --canary local \
  --authorized --out reports/17-aspnet-network-path

redirectible scan \
  'http://localhost:8188/framework/spring/prefix-authority?next=http%3A%2F%2Flocalhost%3A8188%40localhost%3A8183%2Fcollect%3Fcase%3Dspring-userinfo' \
  --param next --trusted-base 'http://localhost:8188' --canary local \
  --authorized --out reports/18-spring-userinfo-prefix

redirectible scan \
  'http://localhost:8188/framework/spring/relative-prefix?next=%2F%2Flocalhost%3A8183%2Fcollect%3Fcase%3Dspring-network-path' \
  --param next --trusted-base 'http://localhost:8188' --canary local \
  --authorized --out reports/19-spring-network-path
