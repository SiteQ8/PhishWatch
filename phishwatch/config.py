"""
PhishWatch Configuration
Central configuration management for all components.
"""

import os
from typing import Dict, List, Tuple


class Config:
    """Base configuration"""

    # Flask
    SECRET_KEY = os.environ.get("SECRET_KEY", "phishwatch-dev-key-change-in-production")

    # Name the API gives in /api/v2/status
    APP_NAME = "PhishWatch"

    # A CertStream server to listen to. Empty: PhishWatch reads the public certificate logs itself
    CERTSTREAM_URL = os.environ.get("CERTSTREAM_URL", "")

    # OpenSquat
    OPENSQUAT_SCAN_INTERVAL = int(os.environ.get("OPENSQUAT_SCAN_INTERVAL", 1800))

    # Detections held in memory
    MAX_DETECTIONS = int(os.environ.get("MAX_DETECTIONS", 5000))

    # The lowest score of each level. A name under the medium one is not kept.
    CRITICAL_THRESHOLD = int(os.environ.get("CRITICAL_THRESHOLD", 90))
    HIGH_THRESHOLD = int(os.environ.get("HIGH_THRESHOLD", 70))
    MEDIUM_THRESHOLD = int(os.environ.get("MEDIUM_THRESHOLD", 50))

    # Your own brands, with commas between them, watched and scored like the built-in ones
    BRANDS: List[str] = [
        b.strip().lower() for b in os.environ.get("BRANDS", "").split(",") if b.strip()
    ]

    # off: only your own brands are watched, and not the words below
    BUILT_IN_WORDS = os.environ.get("BUILT_IN_WORDS", "on").lower() not in ("off", "0", "false")

    # Logging
    LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO")
    LOG_FORMAT = "%(asctime)s [%(levelname)s] %(name)s: %(message)s"

    # Words a name on a new certificate must carry to be looked at
    DEFAULT_WATCHLIST: List[str] = [
        # Major tech / cloud
        "paypal", "microsoft", "google", "amazon", "apple",
        "facebook", "meta", "netflix", "dropbox", "adobe",
        "zoom", "linkedin", "twitter", "instagram", "whatsapp",
        "github", "stackoverflow", "slack", "salesforce", "okta", "atlassian",
        "cloudflare", "aws", "azure",
        # Financial
        "chase", "wellsfargo", "bankofamerica", "citibank",
        "amex", "visa", "mastercard", "coinbase", "binance",
        "stripe", "square", "venmo",
        # Productivity
        "office365", "outlook", "onedrive", "sharepoint",
        "gmail", "drive", "icloud",
        # Social / messaging
        "telegram", "signal", "discord", "tiktok", "snapchat",
        "reddit", "spotify", "twitch", "youtube",
        # E-commerce
        "ebay", "walmart", "target", "shopify", "alibaba",
        # Crypto / fintech
        "metamask", "ledger", "phantom", "opensea",
        # Shipping / logistics
        "fedex", "ups", "usps", "dhl",
        # Industrial vendors and words
        "siemens", "schneider", "rockwell", "honeywell", "abb",
        "emerson", "yokogawa", "mitsubishi", "omron", "beckhoff", "moxa",
        "aveva", "ge-digital",
        "advantech", "triconex", "foxboro", "wonderware",
        "factorytalk", "wincc", "codesys", "scada", "modbus",
        "bacnet", "profinet", "mqtt",
    ]

    # Addresses under which the large clouds put their own services. They get certificates every
    # minute, and a name such as aws or azure in them is not an imitation
    OWN_SITES: Tuple[str, ...] = (
        ".amazonaws.com", ".amazonaws.com.cn", ".aws.dev", ".on.aws", ".a2z.com", ".a2z.eu",
        ".a2z.org.cn", ".amazonwebservices.eu", ".amazonwebservices.com.cn", ".azure.com",
        ".microsoft-int.com", ".cloudflarestorage.com", ".cloudflaressl.com", ".siemens.cloud",
    )

    # Hosts where every customer gets a name of his own under one domain
    SHARED_HOSTS: Tuple[str, ...] = (
        "pages.dev", "workers.dev", "r2.dev", "vercel.app", "netlify.app", "web.app",
        "firebaseapp.com", "github.io", "gitlab.io", "azurewebsites.net", "azurecontainerapps.io",
        "herokuapp.com", "onrender.com", "fly.dev", "surge.sh", "webflow.io", "wixsite.com",
        "weebly.com", "blogspot.com", "wordpress.com", "myshopify.com", "ngrok.io",
        "ngrok-free.app", "trycloudflare.com", "duckdns.org", "ddns.net", "sslip.io", "nip.io",
    )

    # Endings of two parts, such as .com.kw
    SECOND_LEVELS: Tuple[str, ...] = (
        "com", "co", "net", "org", "gov", "edu", "ac", "mil", "sch", "ind",
    )

    # Endings that phishing names favour
    SUSPICIOUS_TLDS: List[str] = [
        ".tk", ".ml", ".cf", ".ga", ".buzz", ".click", ".download",
        ".loan", ".cricket", ".science", ".work", ".party",
        ".top", ".xyz", ".icu", ".cam", ".rest",
    ]

    # ICS / IoT / OT Module (Advanced Feature)
    ICS_VENDORS: List[str] = [
        "siemens", "schneider", "schneider-electric", "rockwell",
        "allen-bradley", "honeywell", "abb", "emerson", "yokogawa",
        "ge-digital", "ge-fanuc", "mitsubishi-electric", "omron",
        "beckhoff", "phoenix-contact", "wago", "moxa", "advantech",
        "deltav", "triconex", "foxboro", "wonderware", "factorytalk",
        "wincc", "step7", "tia-portal", "codesys", "prosafe",
        "centum", "ovation", "experion", "tristation",
    ]

    ICS_PROTOCOLS: List[str] = [
        "modbus", "dnp3", "opcua", "opc-ua", "bacnet", "profinet",
        "ethercat", "ethernet-ip", "hart", "foundation-fieldbus",
        "iec61850", "iec104", "goose", "s7comm", "fins", "melsec",
        "cip", "pccc", "enip",
    ]

    ICS_TERMS: List[str] = [
        "scada", "hmi", "plc", "rtu", "dcs", "ics", "ot-network",
        "industrial", "control-system", "historian", "iiot",
        "smart-grid", "substation", "turbine", "pipeline",
    ]

    IOT_TERMS: List[str] = [
        "iot", "smart-home", "smart-device", "mqtt", "coap",
        "zigbee", "z-wave", "lorawan", "nbiot", "sigfox",
        "firmware-update", "device-management",
    ]

    MITRE_ICS_TECHNIQUES: Dict[str, str] = {
        "T0817": "Drive-by Compromise",
        "T0819": "Exploit Public-Facing Application",
        "T0862": "Supply Chain Compromise",
        "T0865": "Spearphishing Attachment",
        "T0869": "Standard Application Layer Protocol",
    }
