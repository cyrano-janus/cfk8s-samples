# cfk8s-samples

Test-Apps für die Cloud-Foundry-Entwicklungsplattform
[`cfk8s-platform`](https://github.com/cyrano-janus/cfk8s-platform).
Bis 2026-12-17 lagen sie dort unter `samples/`; die Historie ist mit umgezogen.

Getrennt, damit Abhängigkeiten und Schwachstellen der Apps nicht als Befunde
der Plattform zählen.

| App | Zweck |
|---|---|
| `*-hello` (dotnet, go, java, nodejs, php, procfile, python, ruby, static) | Ein Beispiel je Buildpack: zeigt, dass `cf push` für diese Sprache funktioniert. |
| `db-probe` | Misst den Netzweg (TCP) einer App zu ihrem Dienst. Lokal gebaut, mit `binary_buildpack` gepusht. |
| `service-live-probes` | Benutzt die Dienste selbst (SQL, pgvector, AMQP, OpenSearch-Status). Siehe [README](service-live-probes/README.md). |

`db-probe` und `service-live-probes` werden lokal gebaut; die Go-Version in
ihrer `go.mod` bestimmt deshalb die Standardbibliothek im laufenden Programm.
Bei `go-hello` entscheidet das Go-Buildpack der Plattform (siehe Kommentar in
[`go-hello/go.mod`](go-hello/go.mod)).

## Basis-Image-Regeln der Plattform

Seit 2026-12-20 gelten auf der Plattform Basis-Image-Regeln (Standard-Stack `cflinuxfs5`; klassische Buildpacks
und Cloud Native Buildpacks gleichermaßen erlaubt, Docker nur als begründete Ausnahme;
`cfk8s-platform/docs/basis-images-entwurf.md`).

- `make cnb-samples` in `cfk8s-platform` pusht `go-hello`, `nodejs-hello`, `python-hello`, `java-hello` und
  `procfile-hello` mit Paketo-Buildpacks auf `cflinuxfs5`. Die Buildpacks pinnt die Plattform (`versions.env`)
  und übergibt sie per `-b`; die Manifeste hier nennen keine.
- `static-hello`, `ruby-hello`, `php-hello` und `dotnet-hello` laufen mit Paketo auf den CF-Stacks nicht
  (`cfk8s-platform/FINDINGS.md` #39). Sie laufen mit den klassischen Buildpacks `nginx_buildpack`,
  `ruby_buildpack`, `php_buildpack` und `dotnet_core_buildpack` auf `cflinuxfs5` (#40), ebenfalls über
  `make cnb-samples`; klassische Buildpacks auf `cflinuxfs5` sind nach der geänderten Regel ohne Ausnahme erlaubt.
  `ruby-hello` hat dafür ein `Procfile` (puma), weil der klassische Ruby-Buildpack sonst `rackup` startet.
- `db-probe` und `service-live-probes` bleiben beim `binary_buildpack`; seit der Regeländerung vom 2026-12-20
  brauchen sie dafür keine Ausnahme mehr. Braucht eine App hier künftig eine Ausnahme (z. B. `cflinuxfs4` oder
  Docker), gehört sie nach `.cfk8s/ausnahmen.yaml` (Format: `cfk8s-platform/docs/ausnahmen-format.md`), verknüpft
  über die Annotation `cfk8s.io/ausnahmen-repo` im Manifest.

Die Prüfskripte der Plattform (`make live-probes`, `make asg-probe`) erwarten
dieses Repo neben `cfk8s-platform` oder unter dem Pfad in `SAMPLES_DIR`.
