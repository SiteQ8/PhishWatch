# Changelog

## 2.2.0, 23 December 2026

The public CertStream server accepts a connection and sends nothing any more, so the earlier versions found no name on a new certificate. This one reads the certificate logs itself.

- Reads five public logs, seconds after a certificate is written there. `CERTSTREAM_URL` is empty now. Set it to listen to a CertStream server instead
- The dashboard and `/api/v2/status` say how many certificates were read, when the latest was logged, and when the logs do not answer
- A word of four letters or fewer counts only when it stands alone. abb was found in rabbit and in long random names, and filled the list
- The addresses under which the large clouds run their own services are left out. They made up most of what was found. A name that a customer chose for a machine on Azure is still looked at
- A domain is listed once, with the first of its names that is found
- `BUILT_IN_WORDS=off` watches your own brands alone
- DNS is asked only about names whose score can reach the list, and the reading no longer waits for its answer
- The container starts again. The web server it asks for has dropped the kind of worker it named, so it stopped at once
- The source of these names is called Certificates in the dashboard, the API and the export. The filter still takes `certstream`
- 33 watched names, among them telegram, fedex and outlook, are scored as brands. They were watched before, but a name that imitated one seldom reached 50. Names that are everyday words as well, such as target and visa, stay plain words
- stackoverflow, mitsubishi, aveva and ge-digital are watched too. The tool knew them as brands and never looked for them
- Your own brand is scored like the built-in ones. A word added through the API was watched before, but its look-alikes got none of the 35 points of a brand, so nearly all of them stayed under 50 and were never shown. Set `BRANDS`, add the word through the API, or give `--brand` to `phishwatch analyze`
- openSquat looks for a word added through the API too, and a word added to one dashboard stays in it
- A name that the logs hold in its `xn--` form is also shown as the eye reads it, with the look-alike letters named and marked. The dashboard said only that there was one
- The dashboard has a new look in petrol and white. A score is a number with the colour of its level under it, and the messages about new names stand over the charts, where they covered the list before
- The site takes one invented name apart, word by word, with the points the code gives it
- The advice under a score starts with checking the name, because a score proves nothing by itself
- The dashboard and the command line give the level, the brand and the words found in plain English
- An empty dashboard says that nothing has been found yet, and a failed check says that the server gave no score. It showed "undefined" before
- On a phone the list of detections has one name to a row, with its score beside it

## 2.1.0, 22 December 2026

The score has a new scale, so scores from 2.0.0 cannot be compared with the new ones. Before, a name without an industrial word stopped at 63 and could never be high or critical.

- Six parts that add up to 100, and each can reach its full points. The age and the country of a name are gone from the score, because they were never collected and gave every name the same value
- An industrial word without a brand counts as a target. The multiplier of industrial names is the same as before
- Look-alike letters are read as the letters they imitate, so the brand behind them is found, also in a name in its `xn--` form
- The .com of a brand no longer counts as an imitation of it
- 22 industrial words join the watched ones. Without them no industrial name came through the certificate stream
- The source filter of the dashboard finds the names from CertStream. The certificate log has its own field, in the details and in the export
- `CRITICAL_THRESHOLD`, `HIGH_THRESHOLD` and `LOG_LEVEL` work, and Docker Compose reads all settings from `.env`. Settings that did nothing are removed
- The results of openSquat are read in the form it writes them today
- A name is listed once, though its certificate is in several logs

## 2.0.0, 7 March 2026

Rewritten as a package (`phishwatch.core`) with a new API under `/api/v2/`.

- Reads CertStream and openSquat, and keeps the names that carry a watched word
- Scores a name on nine weighted parts, from 0 to 100
- Finds names aimed at industrial systems: 32 vendors, 19 protocols, tied to MITRE ATT&CK for ICS
- Dashboard with four views, fed over WebSocket
- Command line: `phishwatch serve`, `phishwatch analyze` and `phishwatch scan`
- Export to CSV and JSON
- Dockerfile, Docker Compose and tests on Python 3.9 to 3.12

## 1.0.0, 2025

First release, with CertStream, openSquat and a basic dashboard.
