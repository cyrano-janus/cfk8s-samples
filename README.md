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

Die Prüfskripte der Plattform (`make live-probes`, `make asg-probe`) erwarten
dieses Repo neben `cfk8s-platform` oder unter dem Pfad in `SAMPLES_DIR`.
