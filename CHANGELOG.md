# Changelog

## 1.5.2

- Trivy installed by the script is now 0.77.0 (was 0.76.1). An existing `trivy` in `PATH`
  is still used as is.
- No change in what the agent collects or sends.

## 1.5.1

- Fix: with `--no-hostname` the hostname could still be sent inside the Trivy result
  (`Results[].Target` of OS packages). It is now replaced with the distribution name.

## 1.5.0

- Agent 1.5.0: tryb lustra Trivy dla instancji on-prem

## 1.4.3

- First signed release. `secvalis.sh` is published with a detached SSH signature
  (`secvalis.sh.sig`, namespace `secvalis-agent`) and licensed under Apache-2.0.
- No change in what the agent collects or sends compared to 1.4.2.
