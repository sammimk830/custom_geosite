import os
import json
import re
import urllib.request

# 建立 output 資料夾
os.makedirs("data", exist_ok=True)

# 載入標準 config.json
with open("config.json", "r", encoding="utf-8") as f:
    config = json.load(f)

def fetch_content(source):
    """判斷是網址還是本地檔案，並讀取內容"""
    if source.startswith("http://") or source.startswith("https://"):
        print(f"  └─ 正在下載遠端規則: {source}")
        req = urllib.request.Request(source, headers={'User-Agent': 'Mozilla/5.0'})
        try:
            with urllib.request.urlopen(req) as response:
                return response.read().decode('utf-8').splitlines()
        except Exception as e:
            print(f"  └─ 下載失敗 {source}: {e}")
            return []
    else:
        print(f"  └─ 正在讀取本地規則: {source}")
        if os.path.exists(source):
            with open(source, "r", encoding="utf-8") as f:
                return f.readlines()
        else:
            print(f"  └─ 警告：找不到本地檔案 {source}")
            return []

def clean_domain(domain):
    """強制清理域名開頭的 Clash/AdGuard 前綴 (+. 或 .)"""
    domain = domain.strip()
    while domain.startswith("+.") or domain.startswith("."):
        if domain.startswith("+."):
            domain = domain[2:]
        elif domain.startswith("."):
            domain = domain[1:]
    return domain

def is_ip(string):
    """檢查字串是否為 IPv4 / IPv6 / CIDR 網段"""
    ip_pattern = r'^([0-9]{1,3}\.){3}[0-9]{1,3}(/[0-9]{1,2})?$'
    ip6_pattern = r'^([0-9a-fA-F:]+)(/[0-9]{1,3})?$'
    if re.match(ip_pattern, string):
        return True
    if ':' in string and re.match(ip6_pattern, string):
        return True
    return False

# Keep native domain patterns outside data/ (the GeoSite compiler reads every file).
mrs_patterns = {}


def glob_regex(pattern):
    # Classical DOMAIN-WILDCARD matches characters, including dots.
    return "^" + re.escape(pattern).replace(r"\*", ".*").replace(r"\?", ".") + "$"


def domain_rule(pattern):
    """Convert Mihomo domain payloads, where * consumes exactly one label."""
    if pattern.startswith("+."):
        prefix, host = r"([^.]+\.)*", pattern[2:]
    elif pattern.startswith("."):
        prefix, host = r"([^.]+\.)+", pattern[1:]
    else:
        prefix, host = "", pattern

    labels = host.split(".")
    if not all(labels) or "+" in host:
        print(f"Warning: skipped invalid domain pattern {pattern!r}")
        return None
    if "*" not in host and "?" not in host and not pattern.startswith("."):
        return host  # retain existing suffix semantics for plain GeoSite entries

    if any(("+" in label or "*" in label or "?" in label) and label != "*"
           for label in labels):
        print(f"Warning: non-label wildcard treated as a character glob: {pattern!r}")
        return "regexp:^" + prefix + glob_regex(host)[1:]

    body = r"\.".join(r"[^.]+" if label == "*" else re.escape(label)
                      for label in labels)
    rule = "regexp:^" + prefix + body + "$"
    mrs_patterns[rule] = pattern
    return rule


def parse_line(line, attr_tag=""):
    line = line.strip()
    if not line or line.startswith(("#", "//", "payload:")):
        return None
    line = line.split(" #", 1)[0].strip()
    if line.startswith("- "):
        line = line[2:].strip()
    if len(line) >= 2 and line[0] == line[-1] and line[0] in "'\"":
        line = line[1:-1].strip()
    if " @" in line:
        line, attr_tag = line.split(" @", 1)
    attr = f" @{attr_tag.strip()}" if attr_tag else ""

    # Preserve regex metacharacters and commas inside counted repetitions.
    if line.startswith("regexp:"):
        return line + attr
    kind, comma, value = line.partition(",")
    kind = kind.strip().upper() if comma else ""
    if kind in ("REGEXP", "DOMAIN-REGEX", "URL-REGEX"):
        return "regexp:" + value.strip() + attr
    if "//" in line and not line.startswith("http"):
        line = line.split("//", 1)[0].strip()
    domain = line.split(",")[1].strip() if "," in line else line
    if kind in ("IP-CIDR", "IP-CIDR6", "IP-ASN", "GEOIP"):
        return None
    if not domain or domain.startswith("payload") or is_ip(clean_domain(domain)):
        return None
    if kind in ("DOMAIN-WILDCARD", "HOST-WILDCARD"):
        return "regexp:" + glob_regex(domain) + attr
    if kind in ("DOMAIN-SUFFIX", "HOST-SUFFIX") and "*" in domain:
        domain = "+." + clean_domain(domain)
    if kind in ("DOMAIN", "HOST") and not any(c in domain for c in "*?"):
        return "full:" + clean_domain(domain) + attr
    if kind in ("DOMAIN-KEYWORD", "HOST-KEYWORD"):
        return "keyword:" + domain + attr
    rule = domain_rule(domain)
    return rule + attr if rule else None


# 取得 categories 結構（向下相容舊版結構）
categories = config.get("categories", config)

for tag, cat_data in categories.items():
    # 自動忽略以 _ 開頭的說明 Key (例如 _sample_comment)
    if tag.startswith("_"):
        continue

    print(f"\n[ Processing Category: {tag} ]")
    rules_set = set()
    exclude_set = set()

    # 1. 解析 exclude_rules (要排除的黑名單規則)
    exclude_list = cat_data.get("exclude_rules", []) if isinstance(cat_data, dict) else []
    for ex_line in exclude_list:
        parsed_ex = parse_line(ex_line)
        if parsed_ex:
            exclude_set.add(parsed_ex)

    # 2. 彙整來源
    sources = []
    inline_rules = []
    
    if isinstance(cat_data, dict):
        sources.extend(cat_data.get("urls", []))
        sources.extend(cat_data.get("local_files", []))
        inline_rules = cat_data.get("inline_rules", [])
    elif isinstance(cat_data, list):
        sources = cat_data

    # 3. 下載與讀取檔案類來源
    for src_item in sources:
        if isinstance(src_item, dict):
            src_url = src_item.get("url", "")
            attr_tag = src_item.get("attr", "")
        else:
            src_url = src_item
            attr_tag = ""

        lines = fetch_content(src_url)
        for line in lines:
            parsed = parse_line(line, attr_tag)
            if parsed:
                rules_set.add(parsed)

    # 4. 處理 inline_rules
    for inline_line in inline_rules:
        parsed = parse_line(inline_line)
        if parsed:
            rules_set.add(parsed)

    # 5. 執行剔除邏輯 (剪掉 exclude_rules 中的條目)
    final_rules = rules_set - exclude_set

    out_path = f"data/{tag}"
    with open(out_path, "w", encoding="utf-8") as f:
        f.write("\n".join(sorted(list(final_rules))) + "\n")
        
    print(f"  └─ Tag [{tag}] 完成: 原始 {len(rules_set)} 條，排除 {len(exclude_set)} 條，最終輸出 {len(final_rules)} 條。")

print("\n所有 Category 處理完畢！")


with open("mrs-patterns.json", "w", encoding="utf-8") as f:
    json.dump(mrs_patterns, f, sort_keys=True)
