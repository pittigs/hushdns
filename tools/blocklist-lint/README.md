# blocklist-lint

Prüft Blocklisten so, wie hushdns sie liest (`parse_list` in
[`crates/core/src/filter.rs`](../../crates/core/src/filter.rs)), und meldet:

| Meldung | Bedeutung |
|---|---|
| `ungültig` | hushdns verwirft die Zeile, z. B. kosmetische Regeln (`a.test##.ad`) oder Regeln nur für Skripte (`$script`) |
| `doppelt` | dieselbe Domain steht schon weiter oben |
| `abgedeckt` | eine übergeordnete Domain sperrt sie bereits |

Mehrere Dateien werden wie in hushdns als eine gemeinsame Menge geprüft. Kommentare zählen nicht;
`@@`-Ausnahmen, `$badfilter`-Regeln und Hosts-Standardeinträge wie `localhost` zählen als „ignoriert“.

Das Tool ist ein Experiment mit der Sprache [Blood](https://github.com/anomalyco/blood) (pre-alpha).
Es gehört weder zum `hushdns`-Binary noch zur CI. Die Compiler-Version ist in `package.blood` festgelegt.

## Benutzen

Braucht Blood 0.0.30 und Clang 16+.

```sh
cd tools/blocklist-lint
blood build blocklist_lint.main -o blocklist-lint
./blocklist-lint liste.txt weitere.txt
./blocklist-lint --summary liste.txt   # nur Zahlen
```

Exit-Code: `0` ohne Meldungen, `1` mit Meldungen, `2` bei falschem Aufruf oder nicht lesbarer Datei.

## Ändern

`blood check && blood lint && blood test`. Wer die Parser-Regeln in `filter.rs` ändert, muss
`parse_line` in `rules.blood` nachziehen; automatisch geprüft wird das nicht.
