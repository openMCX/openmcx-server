# reSIProcate

OpenMCX keeps reSIProcate in its fork, [github.com/openMCX/resiprocate](https://github.com/openMCX/resiprocate): the
upstream release with OpenMCX's patches as commits on a release branch, each build a tag.

| | |
|---|---|
| Branch | `openmcx-1.14`, from upstream's tag `resiprocate-1.14.0` (632e215) |
| Pinned | commit `6e114d3cb` on branch `openmcx-1.14` (tag `openmcx-1.14.0-1` + the hosts-file fallback); between OpenMCX releases `main` pins a commit of `openmcx-1.14`, and the fork is tagged at the next release |
| Archive | `https://github.com/openMCX/resiprocate/archive/6e114d3cb1cfad67c9136033ac2ed52e111c204e.tar.gz` |
| SHA-256 | `6541a3950c0b5b9727580b927ff31fb90d2f0c4ea789c4dea0083998e717f2ef` (also in `dependencies/lock.json`, `build.sh` and `docker/Dockerfile.dev`/`.centos`) |

Licence: the Vovida Software License 1.0 (BSD-style, with a clause on the name "VOCAL") for rutil, the stack and DUM;
the bundled `rutil/dns/ares` is under the MIT-style c-ares licence. OpenMCX's commits are under the same licence.

The SIP stack of the SIP engine (`src/sip/`), which replaced pjproject (`prototype/resiprocate/PLAN.md`). The
development image builds it (`docker/Dockerfile.dev`, into `/opt/resiprocate`; `docker/Dockerfile.centos` likewise).
`build.sh` downloads the pinned tag unless the work directory already has it, checks its SHA-256 and builds the static
rutil, resip and dum libraries with OpenSSL (repro, media, TURN, tests, popt, GeoIP and DTLS off), with the licence in
`share/doc/resiprocate`, which every image carries as `/usr/share/doc/openmcx/resiprocate-LICENSE.md`:

```sh
dependencies/resiprocate/build.sh /tmp/resiprocate /tmp/resiprocate-build
```

## OpenMCX's commits on `openmcx-1.14`

- `2843a5771` dum: a NOTIFY before the 2xx of its SUBSCRIBE creates the dialog. RFC 6665 section 4.1.2.4, "the
  subscriber MUST be prepared to receive NOTIFY requests before the SUBSCRIBE transaction has completed". DUM answered
  481 to such a NOTIFY (`DialogSet::dispatch` refused any NOTIFY with a To tag and no dialog), and the notifier then
  ended the subscription. With the commit, a NOTIFY for a dialog set that sent the SUBSCRIBE (or REFER) creates the
  dialog, from which `Dialog` makes the client subscription. Other NOTIFYs with a To tag and no dialog are still
  refused with 481. Not proposed upstream (decided 2026-11-22).
- `6e114d3cb` rutil: an A query takes the hosts file when no DNS server answers. The bundled ares ends a query with
  `ARES_ECONNREFUSED` when every server answered SERVFAIL, NOTIMP or REFUSED or could not be reached, and with
  `ARES_ETIMEOUT` when none answered; `DnsStub` took the hosts file for an A query only on the other failures. Docker's
  embedded DNS answers SERVFAIL for a single-label name it does not know, so a SIP core named only in a container's
  hosts file (`extra_hosts: sip-core`, tutorials 2 to 6, 9 and the agent tutorial) did not resolve, and the client
  answered its own REGISTER with 503. Both failures now take the hosts file as well.

## Changing the fork

1. Develop on a `test/` branch of the fork; a `test/` branch here may pin its commit.
2. Before `main` pins it, put the commit on `openmcx-1.14` (or, for a new upstream release, a new `openmcx-X.Y`
   branch from its tag with OpenMCX's commits cherry-picked onto it) and push it. These branches are never rewritten
   or deleted, so every commit `main` ever pinned stays downloadable.
3. Here: the full commit hash in `build.sh`, the URL, size and SHA-256 of its archive in `dependencies/lock.json`, and
   the `RESIPROCATE_*` arguments of `docker/Dockerfile.dev` and `docker/Dockerfile.centos`; the list of commits above;
   then rebuild the development image.
4. At an OpenMCX release, tag the pinned commit `openmcx-X.Y.Z-N` (N counts OpenMCX's releases of that upstream
   release) and pin the tag's archive. Tags are never moved.
