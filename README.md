# <img src="docs/about/mark.svg" width="36" height="36" alt="" align="center"> PhishWatch

<!-- film -->
![Ten seconds of the PhishWatch dashboard: names that imitate two invented brands arrive with their scores, and the details of the one with 81 show a letter that is not what it seems](docs/flow.gif)

Reads the names on new certificates as they come out, and gives each one that carries your brand a score out of 100, so you know where to start.

**[How it works](https://siteq8.github.io/PhishWatch/)** | [بالعربية](#بالعربية)
<!-- /film -->

A phishing site needs a certificate like any other, and every certificate is written to a public log when it is issued. That makes the log the first place where a look-alike name can be seen, often before the site has a page. PhishWatch runs as a web dashboard, on the command line or behind a REST API.

## Run it

With Python 3.9 or later:

```bash
git clone https://github.com/SiteQ8/PhishWatch.git
cd PhishWatch
pip install -e .
BRANDS=yourbrand phishwatch serve
```

Put your own brand where `yourbrand` stands, open http://localhost:5000 and choose **Start monitoring**. On Windows, set the variable first: `set BRANDS=yourbrand`.

With Docker, which also installs [openSquat](https://github.com/atenreiro/opensquat):

```bash
BRANDS=yourbrand docker compose up -d
```

PhishWatch listens to the public CertStream server. When that server does not answer, [Tayyar](https://github.com/SiteQ8/Tayyar) reads the logs on your own machine and sends them on in the same form:

```bash
npx github:SiteQ8/Tayyar serve
CERTSTREAM_URL=ws://127.0.0.1:4000/ BRANDS=yourbrand phishwatch serve
```

## Check one name

```bash
phishwatch analyze xn--dzza-login-verify-s4n.example --brand dazza
phishwatch analyze makeena-turbine-remote-access-login.example --brand makeena --json
```

dazza and makeena are invented brands. The first name comes from the log in its coded form, and the tool reads it:

```
  Domain:       xn--dzza-login-verify-s4n.example
  Reads as:     dаzza-login-verify.example
  Look-alike:   а (U+0430) stands for a
  Score:        67 of 100
  Level:        Medium
  Imitates:     dazza

  What to do:
    - Keep it under watch, because a page may appear on it later
    - Check whether anyone on your network has opened it
    - If the brand is yours, ask the registrar or the host to take it down
    - It has look-alike letters, so read it letter by letter
```

The name is looked up once in DNS. Nothing else is sent to it.

## Where the names come from

| Source | What it gives | Needs |
|---|---|---|
| CertStream | Every new certificate, as it reaches the public logs. A name is looked at when it contains one of your brands or one of 86 built-in words, 22 of them industrial | A CertStream server, set in `CERTSTREAM_URL` |
| openSquat | Newly registered names that match the same words, every 30 minutes | openSquat on the machine, set in `OPENSQUAT_PATH`. Without it this source stays empty |

## What goes into the score

Six parts add up to 100. Critical starts at 90, high at 70, medium at 50, and the dashboard leaves out anything lower.

| Part | Points | Where they come from |
|---|---|---|
| Brand in the name | 35 | One of your own brands, or of the 22 brands and 14 industrial vendors it knows, also when look-alike letters spell it. An industrial word without a brand gives 14 |
| Words in the name | 25 | 5 for each of 28 words such as login, verify and account, and 3 for many hyphens, for many digits and for a very long name |
| Ending of the name | 15 | 17 endings such as .tk, .top and .xyz |
| Look-alike letters | 15 | 13 Cyrillic, Greek and Latin letters that pass for plain ones |
| Random letters | 5 | The entropy of the first part of the name |
| No answer in DNS | 5 | The name does not resolve yet |

An industrial name is one that holds any of 32 vendors, 19 protocols and 27 terms of industrial control and IoT, tied to MITRE ATT&CK for ICS. Its points are multiplied by 1.3 to 1.9, up to 100, because the damage behind it is greater.

The scale changed in 2.1.0. Scores from an earlier version cannot be compared with it, see the [changelog](CHANGELOG.md).

The scores of the names on [the site](https://siteq8.github.io/PhishWatch/) are worked out by this code. After a change to the scoring, run `python scripts/sample.py` again.

## API

| Method | Path | What it does |
|---|---|---|
| `GET` | `/api/v2/status` | State of the monitor and its counters |
| `GET` | `/api/v2/detections` | Detections, filtered by `risk`, `source`, `ics_only` and `limit` (1000 at most) |
| `POST` | `/api/v2/start`, `/api/v2/stop` | Starts and stops the monitor |
| `POST` | `/api/v2/analyze` | Scores one name |
| `GET` `POST` `DELETE` | `/api/v2/keywords` | The watched words. One that you add is scored as your brand, until the next restart |
| `GET` | `/api/v2/export?format=csv` | Everything found so far, as `csv` or `json` |

```bash
curl -X POST http://localhost:5000/api/v2/analyze \
  -H "Content-Type: application/json" \
  -d '{"domain": "dazza-secure-login-verify-account.example"}'
```

## Settings

| Variable | Default | What it sets |
|---|---|---|
| `SECRET_KEY` | a development key | Set your own before anyone else can reach the dashboard |
| `BRANDS` | none | Your own brands, with commas between them, watched and scored like the built-in ones |
| `CERTSTREAM_URL` | `wss://certstream.calidog.io/` | The CertStream server to listen to |
| `OPENSQUAT_PATH` | `/opt/opensquat/opensquat.py` | Where openSquat is installed |
| `OPENSQUAT_SCAN_INTERVAL` | `1800` | Seconds between two openSquat scans |
| `CRITICAL_THRESHOLD` | `90` | Lowest score that counts as critical |
| `HIGH_THRESHOLD` | `70` | Lowest score that counts as high |
| `MEDIUM_THRESHOLD` | `50` | Lowest score that counts as medium. Anything lower is not kept |
| `MAX_DETECTIONS` | `5000` | How many detections are held |
| `LOG_LEVEL` | `INFO` | How much the server writes to its log: `DEBUG`, `INFO`, `WARNING` or `ERROR` |

With Docker, copy `.env.example` to `.env` and change the values there.

## Limits

- A swapped letter such as d4zza for dazza is not caught, because a name is only compared with a brand it carries in full.
- A word counts wherever it stands. The industrial word cip is in recipes, so a harmless name can get points it did not earn.
- Only the .com of a brand counts as its own. The other names a brand owns are scored like any other name.
- Detections stay in memory and are gone after a restart. Export them first.
- The dashboard has no sign-in and listens on every address of the machine. Keep it on a network you trust, or behind a proxy that asks for a sign-in.
- When the CertStream server does not answer, the dashboard still says Monitoring and finds nothing. The log of the server shows the error.
- A score is a hint for an analyst. It is not proof that a site is fraudulent.

## Tests

```bash
pip install -e ".[dev]"
pytest
```

The tests stay off the network, and one of them checks that the site shows the scores the code gives.

<!-- about -->
## In my textbook

<a href="https://cyberingulf.3li.info/"><img src="docs/about/books-en.webp" width="280" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

My textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/), takes three things from this tool: how a phishing name is worded and what gives it away in chapter 2, names that imitate the makers of control systems in chapter 14, and a class exercise on one suspicious name in chapter 21.

PhishWatch is the work of [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait. [My other tools](https://github.3li.info/)

<br clear="both">

<div dir="rtl">

## بالعربية

<!-- film-ar -->
يقرأ أسماء المواقع الجديدة ساعة تصدر شهاداتها، ويعطي كل اسم يحمل علامتك درجة من 100 لتعرف بأيها تبدأ.

**[شرحها](https://siteq8.github.io/PhishWatch/ar/)**
<!-- /film-ar -->

<a href="https://gulfcyber.3li.info/"><img src="docs/about/books-ar.webp" width="280" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

يأخذ كتابي [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/) من هذه الأداة ثلاثة أشياء، هي صياغة الاسم المزيف وما يفضحه في الفصل الثاني، وأسماء تنتحل موردي أنظمة التحكم في الفصل الثاني عشر، وتمرين للموظفين على اسم مشبوه في الفصل السابع عشر.

&rlm;PhishWatch من عمل [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات في الكويت، و[هذه بقية أدواتي](https://github.3li.info/ar/).

<br clear="both">

</div>
<!-- /about -->

## License

MIT, see [LICENSE](LICENSE).
