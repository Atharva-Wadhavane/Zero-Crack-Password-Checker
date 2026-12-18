"""Zero Crack - Password Strength Checker & Generator (Atharva Wadhavane)."""

import math
import re
import secrets
import string
from pathlib import Path

import streamlit as st

st.set_page_config(
    page_title="Zero Crack | Atharva Wadhavane",
    page_icon="🔐",
    layout="centered",
    initial_sidebar_state="expanded",
)

CUSTOM_CSS = """
<style>
    .stApp {
        background-color: #0b1120;
        color: #e2e8f0;
    }
    section[data-testid="stSidebar"] {
        background-color: #111827;
        border-right: 1px solid #1e293b;
    }
    .stAppDeployButton, [data-testid="stAppDeployButton"] {
        display: none !important;
    }
    .hero-banner {
        background: linear-gradient(135deg, #0f172a 0%, #172554 100%);
        border: 1px solid #1e3a8a;
        border-radius: 14px;
        padding: 1.75rem 1.85rem;
        margin-bottom: 1.5rem;
        box-shadow: 0 8px 24px rgba(0, 0, 0, 0.35);
    }
    .hero-banner h1.brand-title {
        font-size: 2.85rem !important;
        font-weight: 800 !important;
        letter-spacing: 0.04em;
        line-height: 1.1 !important;
        margin: 0 0 0.45rem 0 !important;
        padding: 0 !important;
        background: linear-gradient(90deg, #38bdf8, #818cf8);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
    }
    .hero-banner p.brand-desc {
        color: #cbd5e1 !important;
        font-size: 1rem !important;
        margin: 0 0 0.75rem 0 !important;
    }
    .hero-banner .author-tag {
        display: inline-block;
        background-color: rgba(56, 189, 248, 0.12);
        border: 1px solid rgba(56, 189, 248, 0.3);
        color: #7dd3fc;
        font-size: 0.82rem;
        font-weight: 600;
        padding: 0.25rem 0.7rem;
        border-radius: 999px;
    }
    .metric-box {
        background-color: #111827;
        border: 1px solid #1e293b;
        border-radius: 10px;
        padding: 1rem;
        text-align: center;
    }
    .metric-label {
        font-size: 0.78rem;
        color: #94a3b8;
        text-transform: uppercase;
        letter-spacing: 0.05em;
    }
    .metric-value {
        font-size: 1.35rem;
        font-weight: 700;
        margin-top: 0.25rem;
        color: #f8fafc;
    }
    .strength-bar-bg {
        width: 100%;
        height: 14px;
        background-color: #1e293b;
        border-radius: 999px;
        overflow: hidden;
        margin: 0.6rem 0;
    }
    .strength-bar-fill {
        height: 100%;
        border-radius: 999px;
        transition: width 0.25s ease;
    }
    .rule-row {
        padding: 0.3rem 0;
        font-size: 0.95rem;
    }
</style>
"""
st.markdown(CUSTOM_CSS, unsafe_allow_html=True)

SPECIAL_CHARS = "!@#$%^&*()-_=+[]{}|;:,.<>?/"


@st.cache_data
def load_common_passwords(filename: str = "common_passwords.txt") -> set[str]:
    pw_file = Path(__file__).parent / filename
    if not pw_file.exists():
        return set()
    with pw_file.open("r", encoding="utf-8") as f:
        return {line.strip().lower() for line in f if line.strip()}


def get_entropy(password: str) -> float:
    """Compute password entropy in bits: length * log2(character_pool)."""
    if not password:
        return 0.0

    pool = 0
    if re.search(r"[a-z]", password):
        pool += 26
    if re.search(r"[A-Z]", password):
        pool += 26
    if re.search(r"[0-9]", password):
        pool += 10
    # Exclude whitespace so spaces don't inflate the special-character pool
    if re.search(r"[^A-Za-z0-9\s]", password):
        pool += len(SPECIAL_CHARS)

    if pool == 0:
        return 0.0

    return round(len(password) * math.log2(pool), 2)


def find_predictable_patterns(password: str) -> list[str]:
    """Detect common predictable patterns like sequences, years, or weak base words."""
    warnings = []
    lower_pw = password.lower()

    # Check 3+ sequential digits (ascending or descending, e.g. 123, 2345, 321)
    seq_sources = ("0123456789", "9876543210")
    has_seq = any(
        seq[i : i + 3] in lower_pw
        for seq in seq_sources
        for i in range(len(seq) - 2)
    )
    if has_seq:
        warnings.append("Avoid sequential numbers like '123' or '2345'.")

    # Check common years (1980-2029, including 2024, 2025, 2026, 2027)
    if re.search(r"(19[89]\d|20[0-2]\d)", password):
        warnings.append("Avoid using recent or common years (e.g., 2024-2027).")

    # Check common base words or keyboard patterns often paired with digits/years
    weak_words = ("test", "testing", "admin", "password", "qwerty", "asdf", "welcome", "hello", "lenovo", "user")
    if any(word in lower_pw for word in weak_words):
        warnings.append("Avoid common words or keyboard patterns (like 'test', 'hello', or 'qwerty').")

    # Check 3+ repeated characters (e.g. aaa, 111)
    if re.search(r"(.)\1\1", password):
        warnings.append("Avoid repeating the same character multiple times in a row.")

    return warnings


def get_crack_time(entropy_bits: float, is_common: bool) -> str:
    """Rough offline brute-force estimate assuming 10^10 guesses per second."""
    if is_common or entropy_bits <= 0:
        return "Instant"

    guesses_per_sec = 1e10
    seconds = (2 ** max(entropy_bits - 1, 0)) / guesses_per_sec

    if seconds < 1:
        return "Instant"
    if seconds < 3600:
        return "Minutes"
    if seconds < 86400:
        return "Hours"
    if seconds < 86400 * 365:
        return "Days"
    if seconds < 86400 * 365 * 100:
        return "Years"
    return "Centuries+"


def check_password_strength(password: str, common_list: set[str]) -> dict:
    has_8 = len(password) >= 8
    has_12 = len(password) >= 12
    has_upper = bool(re.search(r"[A-Z]", password))
    has_lower = bool(re.search(r"[a-z]", password))
    has_num = bool(re.search(r"[0-9]", password))
    # Do not count regular spaces as special symbols
    has_sym = bool(re.search(r"[^A-Za-z0-9\s]", password))
    is_common = password.lower() in common_list
    pattern_warnings = find_predictable_patterns(password)

    entropy = get_entropy(password)
    crack_time = get_crack_time(entropy, is_common)

    score = 0
    if has_8:
        score += 20
    if has_12:
        score += 15
    if has_upper:
        score += 15
    if has_lower:
        score += 15
    if has_num:
        score += 15
    if has_sym:
        score += 20

    # Deduct points for predictable patterns (sequences, years, common words)
    if pattern_warnings:
        score = max(0, score - 15 * len(pattern_warnings))

    # Any password under 12 characters is capped below "Very Strong"
    if not has_12:
        score = min(score, 80)

    # Common passwords get cracked right away, so cap the score low
    if is_common:
        score = min(score, 10)

    # Align final rating with both checklist score and entropy
    if is_common or score < 40 or entropy < 35:
        label, color = "Weak", "#ef4444"
    elif score < 65 or entropy < 55:
        label, color = "Medium", "#f59e0b"
    elif not has_12 or score < 85 or entropy < 75 or pattern_warnings:
        label, color = "Strong", "#3b82f6"
    else:
        label, color = "Very Strong", "#10b981"

    tips = []
    if is_common:
        tips.append("This password is in the common passwords list. Avoid using it anywhere.")
    if not has_8:
        tips.append("Make it at least 8 characters long (12+ is much safer).")
    elif not has_12:
        tips.append("Try stretching it to 12 or more characters for better protection.")
    if not has_upper:
        tips.append("Add at least one uppercase letter (A-Z).")
    if not has_lower:
        tips.append("Add at least one lowercase letter (a-z).")
    if not has_num:
        tips.append("Add a few digits (0-9).")
    if not has_sym:
        tips.append("Mix in special characters like !, @, #, $, or %.")
    tips.extend(pattern_warnings)

    return {
        "score": score,
        "label": label,
        "color": color,
        "entropy": entropy,
        "crack_time": crack_time,
        "checks": [
            ("At least 8 characters", has_8),
            ("12+ characters (recommended)", has_12),
            ("Uppercase letters (A-Z)", has_upper),
            ("Lowercase letters (a-z)", has_lower),
            ("Numbers (0-9)", has_num),
            ("Special characters (!@#$...)", has_sym),
            ("Not a common leaked password", not is_common),
            ("No predictable patterns or years", not pattern_warnings),
        ],
        "tips": tips,
    }


def make_password(
    length: int,
    use_upper: bool,
    use_lower: bool,
    use_digits: bool,
    use_special: bool,
) -> str:
    """Use secrets (not random) so output isn't predictable."""
    pools = []
    picked = []

    if use_upper:
        pools.append(string.ascii_uppercase)
        picked.append(secrets.choice(string.ascii_uppercase))
    if use_lower:
        pools.append(string.ascii_lowercase)
        picked.append(secrets.choice(string.ascii_lowercase))
    if use_digits:
        pools.append(string.digits)
        picked.append(secrets.choice(string.digits))
    if use_special:
        pools.append(SPECIAL_CHARS)
        picked.append(secrets.choice(SPECIAL_CHARS))

    all_chars = "".join(pools)
    rest = [secrets.choice(all_chars) for _ in range(length - len(picked))]
    chars = picked + rest
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def show_results(res: dict) -> None:
    st.markdown(
        f"""
        <div style="margin-top: 0.75rem;">
            <div style="display: flex; justify-content: space-between; align-items: center;">
                <span style="font-weight: 600;">Rating:
                    <span style="color: {res['color']};">{res['label']}</span>
                </span>
                <span style="color: #94a3b8; font-size: 0.9rem;">{res['score']} / 100</span>
            </div>
            <div class="strength-bar-bg">
                <div class="strength-bar-fill" style="width: {res['score']}%; background-color: {res['color']};"></div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    metrics = [
        ("Strength", res["label"], res["color"]),
        ("Entropy", f"{res['entropy']} bits", "#f8fafc"),
        ("Est. Crack Time", res["crack_time"], "#f8fafc"),
    ]
    for col, (m_label, m_val, m_color) in zip(st.columns(3), metrics):
        with col:
            st.markdown(
                f"""
                <div class="metric-box">
                    <div class="metric-label">{m_label}</div>
                    <div class="metric-value" style="color: {m_color};">{m_val}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )

    st.markdown("#### Rules Check")
    for name, ok in res["checks"]:
        icon = "✅" if ok else "❌"
        text_color = "#e2e8f0" if ok else "#fca5a5"
        st.markdown(
            f"<div class='rule-row' style='color: {text_color};'>{icon} {name}</div>",
            unsafe_allow_html=True,
        )

    if res["tips"]:
        st.markdown("#### Suggestions")
        for tip in res["tips"]:
            st.warning(tip)
    else:
        st.success("Looks solid. This password passes all checks.")


with st.sidebar:
    st.markdown("## Zero Crack")
    st.caption("v1.1 | Built by Atharva Wadhavane")
    st.caption("Lenovo Cybersecurity Internship")
    st.divider()

    st.markdown("#### Privacy Note")
    st.info(
        "Nothing you type here is saved or logged. "
        "All checks run locally in your current browser session."
    )

    st.markdown("#### Quick Tips")
    st.markdown(
        "- Longer passwords (12-16+ chars) are harder to crack than short complex ones.\n"
        "- Avoid reusing the same password across different sites.\n"
        "- Skip personal details like names, birthdays."
    )


st.markdown(
    """
    <div class="hero-banner">
        <h1 class="brand-title">ZERO CRACK</h1>
        <p class="brand-desc">
            Password Strength Checker &amp; Random Password Generator
        </p>
        <span class="author-tag">By Atharva Wadhavane &bull; Cyber Security Internship Project</span>
    </div>
    """,
    unsafe_allow_html=True,
)

common_pw_set = load_common_passwords()

tab_check, tab_gen = st.tabs(["Check Password", "Generate Password"])

with tab_check:
    st.subheader("Check a Password")
    st.write(
        "Type a password below to see its strength score, entropy in bits, "
        "estimated crack time, and whether it shows up in common password lists."
    )

    show_pw = st.toggle("Show password", value=False)

    # Mask characters with CSS instead of type="password" so browsers (like Edge)
    # won't pop up "Suggest strong password" or "Save password", and toggling
    # "Show password" won't clear the input box.
    mask_mode = "none" if show_pw else "disc"
    st.markdown(
        f"""
        <style>
            input[aria-label="Enter password to test"] {{
                -webkit-text-security: {mask_mode};
            }}
        </style>
        """,
        unsafe_allow_html=True,
    )

    user_pw = st.text_input(
        "Enter password to test",
        key="password_input",
        type="default",
        autocomplete="off",
        placeholder="Type or paste a password...",
    )

    if user_pw:
        result = check_password_strength(user_pw, common_pw_set)
        show_results(result)
    else:
        st.info("Start typing a password above to test its strength.")

    with st.expander("Why Weak Passwords Fail"):
        st.markdown(
            """
            - **Dictionary attacks:** Automated tools test millions of leaked passwords
              (like `123456`, `password`, `qwerty`) in under a second.
            - **Brute-force attacks:** Modern GPUs can try billions of combinations per second.
              Adding more characters and mixing character types increases the search space fast.
            - **Entropy:** Measured in bits. Aim for **60+ bits** for regular accounts
              and **80+ bits** for important ones.
            """
        )

with tab_gen:
    st.subheader("Generate a Strong Password")
    st.write(
        "Pick your preferred length and character types. Passwords are generated "
        "using Python's `secrets` module."
    )

    pw_len = st.slider("Password Length", min_value=8, max_value=32, value=16)

    col_left, col_right = st.columns(2)
    with col_left:
        use_up = st.checkbox("Uppercase (A-Z)", value=True)
        use_low = st.checkbox("Lowercase (a-z)", value=True)
    with col_right:
        use_num = st.checkbox("Numbers (0-9)", value=True)
        use_sym = st.checkbox("Special Symbols (!@#$...)", value=True)

    if st.button("Generate Strong Password", type="primary", use_container_width=True):
        if not any([use_up, use_low, use_num, use_sym]):
            st.warning("Select at least one character type first.")
        else:
            st.session_state["generated_password"] = make_password(
                length=pw_len,
                use_upper=use_up,
                use_lower=use_low,
                use_digits=use_num,
                use_special=use_sym,
            )

    if "generated_password" in st.session_state:
        gen_pw = st.session_state["generated_password"]
        st.markdown("#### Generated Password (click the copy icon on the right)")
        st.code(gen_pw, language=None)

        gen_res = check_password_strength(gen_pw, common_pw_set)
        show_results(gen_res)
