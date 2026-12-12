# ADR 0006: A replaced default web page is a deploy; the deleted-binary plant runs from /usr/local/bin

- Status: accepted
- Date: 2026-12-12
- Phase: 10 (`argus hunt --container`)

## Context

BUILD_PLAN.md (Phase 10) says package files that changed in a container are `critical`, because
images are rebuilt, not patched in place. On the first benchmark run that rule produced one
false high: `usr/share/nginx/html/index.html`. The nginx package ships that page as a placeholder,
and deploying a site with `docker cp` replaces it. Every nginx container that serves a site
would raise a critical on day one.

The plan also plants a copy of `sleep` that runs from `/dev/shm` and is then deleted. Docker mounts
`/dev/shm` with `noexec` inside containers, so that plant can't run at all. A program that can't
run is not a test.

## Decision

- **Static web content:** a package file under a web root (`WEB_DIRS`) is reported as `edited` at
  `low` ("replaced, a site deploy?") instead of `tampered` at `critical`, when all of these hold:
  - its name ends in a static-content extension (`.html`, `.css`, `.js`, images, fonts and the like)
  - it has no execute bit

  Content signatures still run on it, so a web shell written over `index.html` is still critical.
  Scripts (`.php`, `.cgi`) and executables in a web root stay critical. The rule applies to every
  hunt, not only containers: on a host, replacing the default page is just as normal.
- **The deleted-binary plant** runs from `/usr/local/bin/kworker` and is then deleted. It tests the
  same thing, a process whose file is gone, which `docker diff` cannot show.

## Consequences

- An attacker who rewrites a package's static page without a signature match (defacement) gets
  `low`, not `critical`. Defacement is visible anyway, and a site deploy is far more common.
- The benchmark has 0 false highs instead of 1, and keeps 9 plants.
