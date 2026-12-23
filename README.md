<!-- logo -->
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/about/logo-dark.svg">
    <img src="docs/about/logo.svg" height="84" alt="PhishWatch">
  </picture>
</p>
<!-- /logo -->

# PhishWatch

PhishWatch follows the public certificate logs, keeps the names that carry a brand you watch, and gives each one a risk score from 0 to 100. It runs as a web dashboard, on the command line or behind a REST API.

A phishing site needs a certificate like any other, and every certificate is written to a public log when it is issued. That makes the log the first place where a look-alike name can be seen, often before the site has a page.

**[Open the sample page](https://siteq8.github.io/PhishWatch/)** to see 20 made-up names, their scores and the reasons.

![The PhishWatch dashboard with a sample of made-up names](screenshots/dashboard-main.png)

## Run it

With Python 3.9 or later:

```bash
git clone https://github.com/SiteQ8/PhishWatch.git
cd PhishWatch
pip install -e .
phishwatch serve
```

Open http://localhost:5000 and choose **Start monitoring**.

With Docker, which also installs [openSquat](https://github.com/atenreiro/opensquat):

```bash
docker compose up -d
```

## Check one name

```bash
phishwatch analyze siemens-modbus-firmware-update-portal.tk
phishwatch analyze siemens-modbus-firmware-update-portal.tk --json
```

```
  Domain:       siemens-modbus-firmware-update-portal.tk
  Score:        100 of 100
  Level:        Critical
  Imitates:     siemens

  Industrial words
  Category:     Industrial Protocol
  Sector:       Energy / Manufacturing
  Vendors:      siemens
  Protocols:    modbus
  ATT&CK ICS:   T0817, T0869
  Confidence:   75%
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

After a change to the scoring, `python scripts/sample.py` works out the sample page again.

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
  -d '{"domain": "paypal-secure-login-verify-account.tk"}'
```

## Settings

| Variable | Default | |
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

- A swapped letter such as g00gle is not caught, because a name is only compared with a brand it carries in full.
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

The tests stay off the network, and one of them checks that the sample page shows the scores the code gives.

## Sample data

The names on the sample page are made up, and the brands in them only serve as examples. A running instance shows its own detections.

<!-- about -->
## The author and the book

<a href="https://cyberingulf.3li.info/"><img src="docs/about/books-en.webp" width="360" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

PhishWatch is by [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait who leads security architecture at one of the largest financial institutions in the country and chairs cybersecurity risk committees in the financial sector in Kuwait and the Arabian Gulf.

Its information is used to update his textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/). Every new wording that shows up in the logs has its words added to the tool, and gives the book a fresh example of a phishing name. It adds:

- How a phishing name is worded, and what gives it away (chapter 2, Threat Actors and Landmark Incidents)
- Names that imitate the vendors of control systems in power and oil (chapter 14, Critical Infrastructure and Operational Technology)
- A class exercise: a suspicious name, its score and the reasons (chapter 21, People, Culture and Workforce)

The [About page](https://siteq8.github.io/PhishWatch/about/) shows where each of these lands in the book.

<br clear="both">

<div dir="rtl">

## عن الأداة والكتاب

<a href="https://gulfcyber.3li.info/"><img src="docs/about/books-ar.webp" width="360" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

أداة تتابع سجلات الشهادات لحظة بلحظة، فتلتقط أسماء المواقع التي تحمل اسم علامة تجارية تحميها وتعطي كل اسم درجة خطورة من 0 إلى 100.

الأداة من إعداد [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات يقود هندسة الأمن في إحدى كبرى المؤسسات المالية في الكويت، ويرأس لجانا لمخاطر الأمن السيبراني في القطاع المالي في الكويت والخليج العربي.

تستخدم معلومات الأداة في تحديث كتابه [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/).

كل صياغة جديدة تظهر في السجلات تضاف كلماتها إلى الأداة، فيجد الكتاب فيها مثالا حديثا على أسماء التصيد.

- كيف يصاغ اسم الموقع المزيف وما الذي يفضحه (الفصل 2، التهديدات والمهاجمون)
- أسماء تنتحل موردي أنظمة التحكم في منشآت الكهرباء والنفط (الفصل 12، أمن الأنظمة الصناعية وإنترنت الأشياء)
- تمرين للموظفين على اسم مشبوه ودرجته وأسبابها (الفصل 17، العنصر البشري والتوعية الأمنية)

في [صفحة عن الأداة](https://siteq8.github.io/PhishWatch/about/ar/) موضع كل إضافة من فصول الكتاب.

<br clear="both">

</div>
<!-- /about -->

## License

MIT, see [LICENSE](LICENSE).
