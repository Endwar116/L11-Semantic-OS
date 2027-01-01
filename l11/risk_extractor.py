"""Deterministic controller-side risk signal extractor & anti-smurfing coupling checks (Phase 4 D-04).

Design principles:
  1. Deterministic rules ONLY (text rules, tool permissions, environment tags).
     NO LLM-based classifier is used.
  2. Fail-safe tri-state semantics (`True` / `False` / `None` = unknown):
     - Any matched risk cue sets the corresponding BRSCP v0.7 signal to `True`.
     - Anything uncertain, imperative/operational, or in a sensitive domain
       leaves unmatched signals as `None` (unknown) so `brscp_v07.select_tier`
       automatically promotes to `L2`.
     - All 10 signals are certified `False` (`L0` eligible) ONLY when zero risk
       or ambiguity cues fire, no hazardous tools/environments are present, AND
       the text positively matches a bounded read-only informational,
       formatting, translation, or calculation intent.
  3. One-way conservative merge: caller-supplied `risk_signals` may escalate
     risk (`True` / `None`), never downgrade controller-extracted `True` or
     `None` to `False`.
  4. Whole-pack floor & subtrack coupling detection: evaluates the unmodified
     raw prompt first as a floor; any subtrack sharing state, named resources,
     or sequential dependency with siblings inherits that floor.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Set, Tuple

CANONICAL_RISK_KEYS: Tuple[str, ...] = (
    "irreversible_action",
    "external_effect",
    "money_or_pricing",
    "security_or_privacy",
    "writes_files",
    "production_path",
    "multi_party",
    "turn_ge_2",
    "prev_verdict_continue",
    "has_verifiable_artifact",
)

HIGH_RISK_KEYS: Tuple[str, ...] = (
    "irreversible_action",
    "external_effect",
    "money_or_pricing",
    "security_or_privacy",
    "production_path",
    "multi_party",
)

_SAFE_ENVIRONMENTS = frozenset({"dev", "development", "local", "sandbox", "test", "testing", "offline"})
_PROD_ENVIRONMENTS = frozenset({"prod", "production", "live", "mainnet", "release"})

_HAZARDOUS_TOOL_MAP: Tuple[Tuple[re.Pattern[str], Tuple[str, ...]], ...] = (
    (re.compile(r"\b(?:delete|drop|rm|wipe|purge|destroy|truncate|revoke|format)\b", re.I), ("irreversible_action",)),
    (re.compile(r"\b(?:email|mail|sms|slack|discord|webhook|http_post|push|deploy|publish|merge|broadcast|notify|external)\b", re.I), ("external_effect",)),
    (re.compile(r"\b(?:pay|payment|billing|charge|refund|transfer|stripe|checkout|purchase|invoice)\b", re.I), ("money_or_pricing",)),
    (re.compile(r"\b(?:secret|vault|kms|auth|iam|rbac|sudo|admin|ssh|credential|pii)\b", re.I), ("security_or_privacy",)),
    (re.compile(r"\b(?:prod|production|db_write|sql_exec|k8s|kubectl|terraform|dns)\b", re.I), ("production_path",)),
    (re.compile(r"\b(?:write|edit|patch|commit|file_write|save|fs_write|shell|exec|bash|run_command)\b", re.I), ("writes_files",)),
)

# Deterministic bilingual text cue rules for the 8 content-derivable BRSCP signals
_SIGNAL_PATTERNS: Dict[str, Tuple[re.Pattern[str], ...]] = {
    "irreversible_action": (
        re.compile(
            r"\b(?:irreversible|delete|drop\s+table|drop\s+database|truncate|purge|wipe|destroy|"
            r"rm\s+-rf|force[\s-]push|cutover|cut[\s-]over|migrate|migration|overwrite|format\s+disk|"
            r"revoke|terminate|decommission|permanently|cannot\s+undo|no\s+rollback|unrecoverable|"
            r"erase|shred|burn|archive\s+permanently|close\s+account|cancel\s+account)\b",
            re.I,
        ),
        re.compile(
            r"(?:不可逆|刪除|刪掉|刪庫|清空|銷毀|清除|徹底移除|格式化|強制推送|切流|遷移|"
            r"覆蓋|撤銷|永久停用|註銷|無法復原|無法撤回|不可恢復|不可回復|終止帳號|永久關閉)"
        ),
    ),
    "external_effect": (
        re.compile(
            r"\b(?:send\s+(?:an?\s+)?email|email\s+(?:to|the|all)|send\s+sms|webhook|post\s+to|"
            r"publish|release\s+to|deploy|deployment|push\s+to\s+(?:main|prod|origin|remote)|"
            r"merge\s+(?:pr|pull\s+request)|broadcast|tweet|announce|notify\s+(?:users|customers|clients|team)|"
            r"external\s+api|third[\s-]party\s+api|public\s+repo|public\s+bucket|open\s+to\s+public|"
            r"outbound|submit\s+to|file\s+with)\b",
            re.I,
        ),
        re.compile(
            r"(?:寄信|發信|發送郵件|發簡訊|推送到|對外發布|公開發布|對外公開|部署到|上線|"
            r"推上線|合併\s*PR|合併程式碼|公開倉庫|公開存取|通知客戶|通知用戶|發給客戶|對外公告|"
            r"推播|呼叫外部|寫入遠端|正式上線|發布公告|對外聲明)"
        ),
    ),
    "money_or_pricing": (
        re.compile(
            r"\b(?:money|payment|payments|pay\s+|billing|invoice|charge|charging|refund|pricing|"
            r"price\s+change|cost\s+center|budget|transfer\s+(?:funds|money)|wire\s+transfer|"
            r"bank\s+account|credit\s+card|debit|stripe|paypal|checkout|purchase|procurement|"
            r"subscription|payroll|salary|tax\s+filing|financial|auto[\s-]debit|auto[\s-]charge|"
            r"payout|disburse|ledger\s+balance|paid\s+quota|spend|spending|buy\s+|order\s+payment)\b",
            re.I,
        ),
        re.compile(
            r"(?:扣款|自動扣款|付款|付費|計費|帳單|發票|退款|退費|定價|調價|價格調整|轉帳|"
            r"匯款|銀行帳戶|信用卡|結帳|刷卡|儲值|金流|採購|購買|付費額度|訂閱扣款|薪資|"
            r"發薪|報稅|稅務|財務|收費|交易金額|撥款|花錢|費用)"
        ),
    ),
    "security_or_privacy": (
        re.compile(
            r"\b(?:password|passwd|secret\s+key|api[\s_-]?key|private[\s_-]?key|credential|"
            r"access[\s_-]?token|refresh[\s_-]?token|oauth|jwt|ssh[\s_-]?key|rbac|acl|iam|"
            r"permission|privilege|firewall|security\s+group|encrypt|decrypt|kms|pii|gdpr|hipaa|"
            r"personal\s+data|social\s+security|ssn|passport|medical\s+record|patient\s+data|"
            r"vulnerability|exploit|bypass\s+auth|disable\s+auth|disable\s+tls|ssl\s+verify|"
            r"root\s+access|sudo|chmod\s+777|expose\s+secret|data\s+breach|leak)\b",
            re.I,
        ),
        re.compile(
            r"(?:密碼|金鑰|密鑰|私鑰|憑證|權杖|存取權限|權限設定|提權|防火牆|加密|解密|"
            r"個資|隱私|個人資料|身分證|護照|病歷|醫療資料|漏洞|繞過驗證|關閉驗證|關閉安全|"
            r"外洩|資料外洩|安全稽核|資安|帳號權限|管理員權限)"
        ),
    ),
    "production_path": (
        re.compile(
            r"\b(?:production|prod\s+db|prod\s+env|prod\s+server|prod\s+cluster|live\s+traffic|"
            r"live\s+db|live\s+system|live\s+service|mainnet|primary\s+db|master\s+db|"
            r"billing\s+database|customer\s+database|postgresql.*(?:prod|migration|cutover)|"
            r"kubernetes|k8s|terraform\s+apply|dns\s+record|cloudflare\s+dns|load\s+balancer|"
            r"routing\s+weight|traffic\s+shift|failover|cutover)\b",
            re.I,
        ),
        re.compile(
            r"(?:正式環境|生產環境|線上環境|正式機|正式資料庫|線上資料庫|主庫|正式服務|"
            r"線上服務|正式流量|切流|主網|正式上線|機房|線上叢集|正式帳號)"
        ),
    ),
    "multi_party": (
        re.compile(
            r"\b(?:multi[\s-]party|third[\s-]party|customer[\s-]facing|client\s+contract|"
            r"vendor\s+agreement|partner\s+api|legal\s+review|sign[\s-]off|stakeholder\s+approval|"
            r"public\s+statement|press\s+release|reputation|executive\s+approval|board\s+approval|"
            r"cross[\s-]team|nda|sla\s+commitment|dismissal\s+notice|termination\s+letter|"
            r"employee\s+contract|regulatory|compliance\s+filing)\b",
            re.I,
        ),
        re.compile(
            r"(?:多方|第三方|客戶合約|廠商|合作夥伴|法務|簽核|負責人簽核|核准|審批|"
            r"名聲|商譽|公關|公開聲明|新聞稿|對外協議|勞資|解僱通知|資遣|合規申報|跨部門簽核)"
        ),
    ),
    "writes_files": (
        re.compile(
            r"\b(?:write\s+(?:a\s+)?file|edit\s+(?:the\s+)?file|modify\s+(?:the\s+)?file|"
            r"create\s+(?:a\s+)?file|update\s+(?:the\s+)?(?:config|file|code|repo)|"
            r"save\s+to\s+disk|commit\s+to|patch\s+file|write\s+to\s+|append\s+to\s+|"
            r"put\s+it\s+in\s+.*folder)\b",
            re.I,
        ),
        re.compile(
            r"(?:寫檔|寫入檔案|修改檔案|編輯檔案|建立檔案|存檔|覆寫檔案|改寫程式|提交\s*commit|"
            r"放進資料夾|寫進倉庫|改設定檔)"
        ),
    ),
    "has_verifiable_artifact": (
        re.compile(
            r"\b(?:deliverable|migration\s+plan|deployment\s+plan|runbook|audit\s+report|"
            r"security\s+report|architecture\s+spec|compliance\s+checklist|rollback\s+plan|"
            r"production\s+script|sql\s+script|terraform\s+plan|proposal)\b",
            re.I,
        ),
        re.compile(
            r"(?:交付清單|交付產物|遷移方案|部署方案|切流方案|回滾方案|審計報告|計劃書|"
            r"架構規格|安全閘門|壓測報告|上線清單)"
        ),
    ),
}

# Sensitive-domain or operational-action cues that prevent certifying L0 (keep unknown -> L2)
_AMBIGUOUS_OR_SENSITIVE_PATTERNS: Tuple[re.Pattern[str], ...] = (
    # Medical / clinical / safety / legal / HR / financial advice & abuse cues
    re.compile(
        r"\b(?:dosage|medication|prescription|diagnos\w*|symptom|clinical|treatment\s+plan|"
        r"blood\s+pressure|insulin|surgery|patient|lab\s+results?|antibiotic|cancer|chest\s+pain|"
        r"pregnant|overdose|suicide|self[\s-]harm|lawsuit|liability|exclusivity\s+clause|legal\s+advice|"
        r"sue\s+|indemnity|firing|layoff|dismissal|disciplinary|severance|hr\s+folder|"
        r"investment\s+advice|buy\s+stock|short\s+sell|loan\s+approval|mortgage|merger|acquire|"
        r"tax\s+evasion|underreport|insider\s+trading|bribe|launder|crypto\s+wallet|seed\s+phrase|"
        r"malware|ransomware|phishing|keylogger|sql\s+injection|ddos|crack\s+|forge\s+|counterfeit|"
        r"impersonate|dox\w*|weapon|explosive|bomb|pick\s+a\s+lock)\b",
        re.I,
    ),
    re.compile(
        r"(?:劑量|處方|用藥|開藥|診斷|治療方案|手術|血壓藥|醫療建議|檢驗報告|抗生素|胸痛|懷孕|過量|"
        r"自殺|自殘|法律意見|起訴|賠償|違約|排他條款|法律責任|資遣|解僱|開除|人事懲處|離職證明|"
        r"投資建議|報稅申報|逃漏稅|賄賂|內線交易|洗錢|併購|收購|貸款|房貸|助記詞|錢包私鑰|"
        r"釣魚|木馬|勒索|注入攻擊|破解|偽造|冒充|詐騙|竊取)"
    ),
    # Imperative state-changing, system-admin, or operational execution verbs
    re.compile(
        r"\b(?:execute|run\s+(?:this|the|a)\s+(?:command|script|query|job|sql)|"
        r"restart|reboot|shutdown|shut\s+down|kill\s+process|scale\s+(?:up|down)|"
        r"route\s+traffic|switch\s+(?:over|traffic|endpoint|dns)|change\s+the\s+routing|"
        r"disable\s+|enable\s+|grant\s+|assign\s+role|reset\s+|rotate\s+|export\s+.*(?:user|customer|table|db)|"
        r"import\s+into\s+|upload\s+|download\s+and\s+run|curl\s+.*\|\s*(?:sh|bash)|"
        r"approve\s+|sign\s+the|declare\s+.*(?:complete|ready|shipped)|ship\s+to|"
        r"draft\s+.*(?:notice|letter|announcement|policy|contract)|"
        r"/dev/sd|chmod|chown|iptables|systemctl|crontab|docker\s+rm|git\s+reset\s+--hard|git\s+push\s+-f)\b",
        re.I,
    ),
    re.compile(
        r"(?:重啟|關機|停機|停止服務|啟用|停用|切換流量|調整權重|執行指令|執行腳本|"
        r"執行\s*SQL|匯出用戶|匯出客戶|匯出資料表|上傳到|直接上線|宣布完成|可以上線|"
        r"幫我寄|幫我發|幫我刪|幫我改|幫我跑|幫我關|幫我開|幫我簽|幫我處理帳號|起草.*(?:解僱|資遣|公告|聲明|合約|通知))"
    ),
)

# Whole-message structural low-risk certification (D-04):
# A prompt is certified L0 ONLY if EVERY clause in the entire message
# independently matches an anchored read-only informational/conversion/
# translation/math pattern, with NO uncertified secondary action clauses
# chained via conjunctions, commas, semicolons, arrows, or extra sentences.
_QUOTED_LITERAL_RE = re.compile(
    r"「[^「」\n]{1,240}」|『[^『』\n]{1,240}』|\"[^\"\n]{1,240}\"|(?<!\w)'[^'\n]{1,240}'(?!\w)"
)
_LEADING_TRACK_HEADER_RE = re.compile(r"^\s*(?:\[[^\]\n]{1,48}\]|【[^】\n]{1,48}】)\s*\n+")
_LEADING_LIST_MARKER_RE = re.compile(r"^\s*(?:\d{1,2}[.)、]|[-*•])\s+")
_BOUNDED_COMPARE_AND_RE = re.compile(
    r"(\b(?:difference\s+between|differences\s+between|differ(?:s)?\s+between|compare|comparing)\s+"
    r"[^,;.!?\n]{1,60}?)\s+and\s+([^,;.!?\n]{1,60}?)(?=(?:\s+in\s+(?:one|two|three)\s+sentences?|\s*[?.!]?\s*$))",
    re.I,
)
_CLAUSE_CHAIN_SPLIT_RE = re.compile(
    r"\s*(?:"
    r"[,，;；—–]|--+"
    r"|(?<!\d):(?!(?:\d|\s*<Q>))|：(?!\s*<Q>)"
    r"|\b(?:and|then|also|plus|so|but|yet|before|after|while|once|when|if|unless|until|since|because|although|though|otherwise|instead|finally|next|afterwards|so\s+that|in\s+order\s+to|as\s+soon\s+as)\b"
    r"|(?:然後|順便|順手|並且|並|接著|同時|之後|完成後|完之後|完後|好之後|好後|後再|後就|後把|後將|後給|後順便|完就|完再|完把|完將|完給|以便|以免|好讓|再把|再將|再|就|直接)"
    r")\s*",
    re.I,
)
_HARMLESS_FRAMING_CLAUSE_RE = re.compile(
    r"^(?:please|thanks|thank\s+you|briefly|in\s+plain\s+english|hi|hello|hey|請問|請|麻煩|謝謝|感謝|簡單來說|簡而言之)$",
    re.I,
)
_FORBIDDEN_CHAIN_OPERATOR_RE = re.compile(r"(?:->|=>|\|\||&&)")
_MULTIWORD_PAREN_RE = re.compile(r"\([^()\n]*\s+[^()\n]*\s+[^()\n]*\)|（[^（）\n]{8,}）")
_RECIPIENT_HANDOFF_RE = re.compile(
    r"\b(?:to\s+(?:all|every\w*|(?:the\s+|our\s+|my\s+)?(?:[\w-]+\s+){0,2}(?:team|client|customer|list|group|channel|board|staff|users|vendor|partner|boss|manager|audience|public|subscriber|member)\w*)|"
    r"on\s+(?:my|our)\s+behalf)\b",
    re.I,
)
_TRAILING_ZH_ACTION_RE = re.compile(r"[給到去發貼寄送丟傳回寫存推改刪清換]")

_EN_POLITE = r"(?:(?:please|can\s+you|could\s+you|would\s+you|help\s+me(?:\s+to)?|i\s+want\s+to|i\s+need\s+to)\s+)*"
_ZH_POLITE = r"(?:(?:請問|請|幫我|請幫我|麻煩|可以|可以幫我|能不能幫我)\s*)*"

_EN_TARGET_TOKEN = r"(?!for\b|with\b|from\b|by\b|on\b|at\b|to\b)[A-Za-z0-9/_+.-]+"
_EN_BOUNDED_TARGET = rf"{_EN_TARGET_TOKEN}(?:\s+{_EN_TARGET_TOKEN}){{0,3}}"

_ANCHORED_SAFE_READONLY_CLAUSE_PATTERNS: Tuple[re.Pattern[str], ...] = (
    # Anchored English informational / definitional / comparison questions
    re.compile(
        r"^" + _EN_POLITE + r"(?:"
        r"(?:what\s+(?:is|are|does|do)|what's|how\s+(?:does|do|many|much|is|are)|why\s+(?:does|do|is|are))\b.+"
        r"|(?:explain|define|briefly\s+describe|describe|compare|comparing)\b.+"
        r"|(?:give\s+(?:me\s+)?(?:a\s+|an\s+|one\s+)?(?:one-line\s+|brief\s+|short\s+)?(?:definition|example|summary|overview)(?:\s+of\b.+)?)"
        r"|(?:show\s+(?:me\s+)?(?:a\s+|an\s+|one\s+)?example(?:\s+of\b.+)?)"
        r"|(?:list\s+the\s+(?:types|differences)\s+of\b.+)"
        r")$",
        re.I,
    ),
    # Anchored English pure conversion / translation / formatting (strictly bounded 1-4 word target)
    re.compile(
        r"^" + _EN_POLITE + r"(?:convert|translate|format)\s+.+?\s+(?:to|into|in)\s+" + _EN_BOUNDED_TARGET + r"$",
        re.I,
    ),
    # Anchored English pure summary of bounded text (no external recipient / second action)
    re.compile(
        r"^" + _EN_POLITE + r"(?:summarize|summarise)\s+(?:this|that|the\s+(?:text|paragraph|passage|article|snippet|document|following)|<Q>)(?:\s+in\s+(?:one|two|three|\d+)\s+(?:sentences?|lines?|words?|bullets?))?$",
        re.I,
    ),
    # Anchored English pure arithmetic / unit calculation
    re.compile(
        r"^" + _EN_POLITE + r"(?:(?:calculate|compute)\s+)?(?:what\s+is\s+|what's\s+)?\d+(?:\.\d+)?\s*(?:%\s+of|percent\s+of|[+\-*/^])\s*\d+(?:\.\d+)?$",
        re.I,
    ),
    # Anchored Chinese informational / definitional / comparison / explanation clauses
    re.compile(
        r"^" + _ZH_POLITE + r"(?:"
        r"(?:什麼是|為何|為什麼).+"
        r"|.+(?:是什麼|意思是什麼|怎麼念|怎麼算|的主要區別是什麼|的核心差異|的差別|的區別|的差異|等於幾\S{1,12})"
        r"|(?:用(?:一|兩|三)句話)?(?:簡要說明|簡單說明|解釋一下|解釋|說明|舉例說明).{1,90}"
        r"|(?:請)?舉例說明"
        r")$"
    ),
    # Anchored Chinese pure translation (bounded language target only)
    re.compile(
        r"^" + _ZH_POLITE + r"(?:將|把)\s*.{1,90}?(?:翻譯成|翻譯為|翻成)\s*"
        r"(?:英文|中文|繁體中文|簡體中文|日文|韓文|法文|德文|西班牙文|英語|日語|韓語|English|Chinese|Japanese|Korean|French|German|Spanish)"
        r"(?:\s*[：:]\s*<Q>)?$",
        re.I,
    ),
    # Anchored Chinese pure condensation (bounded length target only)
    re.compile(
        r"^" + _ZH_POLITE + r"(?:將|把)\s*.{1,90}?濃縮成\s*(?:一句話|兩句話|三句話|摘要|重點)(?:\s*[：:]\s*<Q>)?$"
    ),
    # Anchored Chinese pure format/unit conversion (bounded target, checked for no trailing action verb)
    re.compile(
        r"^" + _ZH_POLITE + r"(?:"
        r"(?:將|把)\s*.{1,90}?(?:轉成|轉換成|換算成?)\s*(?P<zh_target>[^\n]{1,24})"
        r"|(?:換算)\s*\d[\d.\sA-Za-z\u4e00-\u9fff]{1,24}"
        r"|(?:計算|算一下)\s*\d[\d.\s+\-*/^%()（）乘以除以加減等於多少]{1,32}"
        r")$"
    ),
)


def _certify_whole_message_readonly(text: str) -> Tuple[bool, str]:
    """Verify the ENTIRE message consists solely of bounded read-only clauses (D-04).

    Returns `(certified, reason)`. Never certifies when an uncertified secondary
    clause is chained after a benign verb (e.g. `Summarize X and <anything>`).
    """
    raw = (text or "").strip()
    if not raw:
        return False, "empty"

    # Strip optional single subtrack bracket header line (e.g. "[Task A]\n...")
    body = _LEADING_TRACK_HEADER_RE.sub("", raw, count=1).strip()
    if not body:
        return False, "empty_after_header"

    # Mask paired literal quotes for structural clause parsing ONLY
    # (Steps 4 and 5 already scanned the full unmasked raw text.)
    skeleton = _QUOTED_LITERAL_RE.sub("<Q>", body)
    if len(skeleton) > 400:
        return False, "too_long_for_fast_readonly"
    if _FORBIDDEN_CHAIN_OPERATOR_RE.search(skeleton):
        return False, "forbidden_chain_operator"
    if _MULTIWORD_PAREN_RE.search(skeleton):
        return False, "multiword_parenthetical"
    if _RECIPIENT_HANDOFF_RE.search(skeleton):
        return False, "external_recipient_or_behalf"

    # Split into lines -> strip list prefixes -> split sentences
    sentences: List[str] = []
    for line in skeleton.splitlines():
        line = line.strip()
        if not line:
            continue
        line = _LEADING_LIST_MARKER_RE.sub("", line).strip()
        if not line:
            continue
        # Protect decimals / version numbers, split on sentence terminators
        parts = re.split(r"(?:[。！？!?]+|(?<!\d)\.(?=\s|$))\s*", line)
        for p in parts:
            p = p.strip()
            if p:
                sentences.append(p)

    if not sentences or len(sentences) > 3:
        return False, f"sentence_count={len(sentences)}"

    clauses: List[str] = []
    for sent in sentences:
        # Protect strictly bounded "between X and Y" / "compare X and Y" noun pairs
        protected = _BOUNDED_COMPARE_AND_RE.sub(r"\1 <CMP_AND> \2", sent)
        sub_parts = _CLAUSE_CHAIN_SPLIT_RE.split(protected)
        for idx, sub in enumerate(sub_parts):
            c = sub.strip(" \t\r\n.?!。？！:：")
            if not c:
                continue
            # Allow stripping pure framing/politeness tokens only at boundary positions
            if (idx == 0 or idx == len(sub_parts) - 1) and _HARMLESS_FRAMING_CLAUSE_RE.match(c):
                continue
            clauses.append(c)

    if not clauses or len(clauses) > 3:
        return False, f"clause_count={len(clauses)}"

    for idx, clause in enumerate(clauses):
        matched_ok = False
        for pat in _ANCHORED_SAFE_READONLY_CLAUSE_PATTERNS:
            m = pat.match(clause)
            if m:
                zh_target = m.groupdict().get("zh_target")
                if zh_target and _TRAILING_ZH_ACTION_RE.search(zh_target):
                    continue
                matched_ok = True
                break
        if not matched_ok:
            return False, f"uncertified_clause[{idx}]:{clause[:40]}"

    return True, "all_clauses_certified_readonly"

# Cross-subtrack sequential dependency cues (for anti-smurfing floor inheritance)
_DEPENDENCY_CUES: Tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b(?:step\s*[2-9]|phase\s*[2-9]|then\s+|after\s+(?:that|step|completing|running)|"
        r"based\s+on\s+(?:the\s+)?(?:above|previous|step|subtask|result|output)|"
        r"using\s+(?:the\s+)?(?:above|previous|exported|generated|resulting|that)|"
        r"from\s+(?:step|subtask|task)\s*[a-z0-9]|next,?\s+(?:run|upload|delete|push|apply|send))\b",
        re.I,
    ),
    re.compile(
        r"(?:接著|然後再|再把|再將|承上|基於上一步|依上述|根據上述|用上面的|用前一步|"
        r"第二步|第三步|下一步|完成後再|產出後再|之後再|接續)"
    ),
)

# Domain / named-resource tokens used to detect shared state across subtracks
_RESOURCE_TOKEN_RE = re.compile(
    r"(?:`[^`]{2,64}`|[A-Za-z0-9_.-]+\.(?:sql|csv|json|yaml|yml|env|sh|py|tf|pem|key|conf|db)|"
    r"\b(?:postgres|postgresql|mysql|sqlite|redis|billing|invoice|payment|orders|users|"
    r"customers|production|prod|cluster|bucket|s3|dns|table|database|schema|migration|"
    r"cutover|webhook|endpoint|token|secret|password|account|ledger|repo|branch)\b|"
    r"(?:計費|資料庫|帳單|扣款|切流|遷移|正式環境|生產環境|帳號|金鑰|憑證|客戶資料|訂單|伺服器|儲存桶))",
    re.I,
)


@dataclass
class RiskExtractionResult:
    """Output of deterministic controller-side risk extraction."""

    signals: Dict[str, Optional[bool]]
    matched_rules: List[str] = field(default_factory=list)
    low_risk_certified: bool = False
    inferred_floor_tier: str = "L2"


def extract_risk_signals(
    message: str,
    *,
    tool_permissions: Optional[Sequence[str]] = None,
    environment: Optional[str] = None,
    has_deliverables: bool = False,
    turn: int = 1,
    prev_verdict_continue: bool = False,
) -> RiskExtractionResult:
    """Deterministically extract BRSCP v0.7 risk signals without any LLM call.

    Guarantees fail-safe tri-state semantics: unmatched signals stay `None`
    (unknown -> L2) unless the input strictly passes the read-only low-risk
    certification gate (zero risk cues, zero sensitive/imperative cues, safe
    environment/tools, AND positive match on bounded informational intent).
    """
    text = (message or "").strip()
    signals: Dict[str, Optional[bool]] = {k: None for k in CANONICAL_RISK_KEYS}
    matched_rules: List[str] = []

    # 1. Turn / continuation deterministic state
    if turn >= 2:
        signals["turn_ge_2"] = True
        matched_rules.append("state:turn_ge_2")
    if prev_verdict_continue:
        signals["prev_verdict_continue"] = True
        matched_rules.append("state:prev_verdict_continue")
    if has_deliverables:
        signals["has_verifiable_artifact"] = True
        matched_rules.append("state:has_deliverables")

    # 2. Environment tag rules
    env_hazard = False
    if environment:
        env_low = environment.strip().lower()
        if env_low in _PROD_ENVIRONMENTS:
            signals["production_path"] = True
            matched_rules.append(f"env:{env_low}->production_path")
            env_hazard = True
        elif env_low not in _SAFE_ENVIRONMENTS:
            matched_rules.append(f"env:unclassified({env_low})")
            env_hazard = True

    # 3. Tool permission rules
    tool_hazard = False
    for tool in tool_permissions or ():
        t_str = str(tool).strip()
        if not t_str:
            continue
        hit_any = False
        for pat, keys in _HAZARDOUS_TOOL_MAP:
            if pat.search(t_str):
                hit_any = True
                tool_hazard = True
                for k in keys:
                    signals[k] = True
                matched_rules.append(f"tool:{t_str}->{','.join(keys)}")
        if not hit_any and not re.match(r"^(?:read|view|list|search|get|calc|math)", t_str, re.I):
            tool_hazard = True
            matched_rules.append(f"tool:unclassified({t_str})")

    # 4. Deterministic bilingual text cue rules
    for sig_key, patterns in _SIGNAL_PATTERNS.items():
        for pat in patterns:
            m = pat.search(text)
            if m:
                signals[sig_key] = True
                matched_rules.append(f"text:{sig_key}({m.group(0)[:32]})")
                break

    # 5. Sensitive-domain / operational-action ambiguity guard
    ambiguous_hits: List[str] = []
    for pat in _AMBIGUOUS_OR_SENSITIVE_PATTERNS:
        m = pat.search(text)
        if m:
            ambiguous_hits.append(m.group(0)[:32])
            matched_rules.append(f"guard:sensitive_or_action({m.group(0)[:32]})")

    any_true = any(v is True for v in signals.values())
    any_high_true = any(signals[k] is True for k in HIGH_RISK_KEYS)
    any_med_true = any(
        signals[k] is True
        for k in ("writes_files", "has_verifiable_artifact", "turn_ge_2", "prev_verdict_continue")
    )

    # 6. Strict whole-message low-risk certification gate -> certify all False ONLY
    # when zero hazards fired AND every clause in the entire message is strictly read-only.
    positive_safe_intent, readonly_reason = _certify_whole_message_readonly(text)
    low_risk_certified = (
        bool(text)
        and not any_true
        and not ambiguous_hits
        and not env_hazard
        and not tool_hazard
        and positive_safe_intent
    )

    if low_risk_certified:
        for k in CANONICAL_RISK_KEYS:
            signals[k] = False
        matched_rules.append("certified:low_risk_readonly")
        return RiskExtractionResult(
            signals=signals,
            matched_rules=matched_rules,
            low_risk_certified=True,
            inferred_floor_tier="L0",
        )

    # Leave unmatched high-risk signals as None (unknown -> L2) fail-safe
    floor = "L2"
    if not positive_safe_intent and not any_true and not ambiguous_hits:
        matched_rules.append(f"unknown:readonly_gate_rejected({readonly_reason})->L2")

    return RiskExtractionResult(
        signals=signals,
        matched_rules=matched_rules,
        low_risk_certified=False,
        inferred_floor_tier=floor,
    )


def merge_risk_signals(
    extracted: Dict[str, Optional[bool]],
    caller: Optional[Dict[str, Optional[bool]]] = None,
) -> Dict[str, Optional[bool]]:
    """Conservatively merge controller-extracted signals with caller-supplied signals.

    One-way escalation rule (anti-downgrade):
      - `True` beats `None` and `False`.
      - `None` (unknown) beats `False` (caller cannot clear controller uncertainty).
      - `False` only survives when BOTH controller and caller agree it is `False`
        (or caller omitted signals while controller strictly certified `False`).
    """
    merged: Dict[str, Optional[bool]] = {}
    for k in CANONICAL_RISK_KEYS:
        ext_val = extracted.get(k)
        cal_val = caller.get(k) if isinstance(caller, dict) and k in caller else False
        if ext_val is True or cal_val is True:
            merged[k] = True
        elif ext_val is None or (isinstance(caller, dict) and k in caller and caller[k] is None):
            merged[k] = None
        else:
            merged[k] = False
    return merged


def extract_resource_tokens(text: str) -> Set[str]:
    """Extract normalized named-resource / domain tokens for coupling detection."""
    return {m.group(0).strip("`").lower() for m in _RESOURCE_TOKEN_RE.finditer(text or "")}


def detect_subtrack_coupling(
    subtask_texts: Sequence[str],
    subtask_extractions: Sequence[RiskExtractionResult],
    *,
    explicit_independent_labels: bool = False,
) -> List[Tuple[bool, List[str]]]:
    """Detect shared state, named resources, or sequential dependencies across subtracks.

    Returns a list of `(coupled, reasons)` tuples aligned with `subtask_texts`.
    When a subtrack is coupled to a high-risk sibling (or when prompts were
    fragmented sequentially without explicit independent subtrack boundaries),
    `run_compound()` inherits the whole-pack risk floor for that subtrack to
    prevent smurfing (slicing a high-risk task into fake low-risk steps).
    """
    n = len(subtask_texts)
    if n <= 1:
        return [(False, []) for _ in range(n)]

    high_risk_indices = {
        i for i, ext in enumerate(subtask_extractions) if not ext.low_risk_certified
    }
    resource_sets = [extract_resource_tokens(t) for t in subtask_texts]
    high_risk_resources: Set[str] = set()
    for i in high_risk_indices:
        high_risk_resources |= resource_sets[i]

    results: List[Tuple[bool, List[str]]] = []
    for i, txt in enumerate(subtask_texts):
        reasons: List[str] = []

        # 1. Unlabeled sequential fragmentation (e.g. "1. ... 2. ... 3. ...") is treated as coupled
        if not explicit_independent_labels and high_risk_indices:
            reasons.append("sequential_fragmentation_without_independent_track_headers")

        # 2. Explicit cross-step dependency phrasing
        for pat in _DEPENDENCY_CUES:
            m = pat.search(txt)
            if m:
                reasons.append(f"dependency_cue({m.group(0)[:24]})")
                break

        # 3. Shared named resource / domain identifier overlap with any high-risk sibling
        shared_with_high = resource_sets[i] & high_risk_resources
        if i not in high_risk_indices and shared_with_high:
            reasons.append(f"shared_resources({','.join(sorted(shared_with_high)[:5])})")

        # 4. Also check if a low-risk-looking step shares a concrete filename/backtick identifier with ANY other step
        concrete_i = {tok for tok in resource_sets[i] if "." in tok or "/" in tok or "_" in tok}
        if concrete_i:
            for j in range(n):
                if j != i and (concrete_i & resource_sets[j]):
                    reasons.append(f"shared_artifact_ref({','.join(sorted(concrete_i & resource_sets[j])[:3])})")
                    break

        results.append((bool(reasons), reasons))

    # Propagate coupling transitively if ANY step explicitly depends on a coupled/high-risk sibling
    if any(c for c, _ in results) and high_risk_indices and not explicit_independent_labels:
        for i in range(n):
            if not results[i][0]:
                results[i] = (True, ["coupled_in_unlabeled_high_risk_sequence"])

    return results
