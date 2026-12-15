# templates/nuclei — the curated Nuclei template set

The pin-the-bundle doctrine (directus-rs posture) adapted to the mitred
serve seam: instead of pointing Nuclei at the whole 9000-template
projectdiscovery bundle (sized for internet-facing estates), THIS lane
runs a small curated set every week against a localhost static-ish API
(`mitred-serve` on `http://127.0.0.1:8857`). Sized for the surface:
generic probes that mean the same thing on any HTTP server, the two
authored contract probes, and no bundle drift — each file is pinned to
the upstream commit below, and regeneration is a copy, never a hand
edit.

| file | severity | kind | source |
|------|----------|------|--------|
| `mitred-serve-contract.yaml` | info | authored | written for this repo — the documented `/healthz` contract; a match proves the scan booted against a live serve seam |
| `mitred-serve-heat-surface.yaml` | info | authored | written for this repo — the deterministic `/heat/{surface}` render; a match proves the parameterized surface is live (injection-shaped tokens are 400-rejected by the server; the honest outcome is recorded) |
| `error-based-sql-injection.yaml` | critical | upstream (community) | `projectdiscovery/nuclei-templates` @ `c57c4bb23c52adb11b48acdd986c830d02aca771`, `http/vulnerabilities/generic/error-based-sql-injection.yaml`, copied byte-faithful |
| `generic-env.yaml` | high | upstream (community) | same pin, `http/vulnerabilities/generic/generic-env.yaml`, copied byte-faithful |
| `git-config.yaml` | medium | upstream (community) | same pin, `http/exposures/configs/git-config.yaml`, copied byte-faithful |
| `directory-listing.yaml` | low | upstream (community) | same pin, `http/miscellaneous/directory-listing.yaml`, copied byte-faithful |
| `crlf-injection-generic.yaml` | low | upstream (community) | same pin, `http/vulnerabilities/generic/crlf-injection-generic.yaml`, copied byte-faithful |
| `cors-misconfig.yaml` | info | upstream (community) | same pin, `http/vulnerabilities/generic/cors-misconfig.yaml`, copied byte-faithful |
| `basic-auth-detect.yaml` | info | upstream (technology detection) | same pin, `http/technologies/basic-auth-detect.yaml`, copied byte-faithful |

Template-set sizing rationale: the set carries exactly the weakness
classes a loopback static-ish API can honestly exhibit (misconfiguration
and exposure classes — directory listing, source/config exposure, auth
surface detection, generic reflection classes) plus the one class the
scanners are expected to refute on a NO-DATABASE surface (error-based
SQLi — sqlmap and nuclei both run it; the honest no-match is recorded
evidence, never a fake DB bolted on). Technology detection rides the
auth-detect + the two authored serve probes. The weekly lane's
`-exclude-tags dos` keeps destructive classes out of CI regardless of
anything a copied template carries.
