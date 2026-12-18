# Zero Crack

Password Strength Checker & Random Password Generator built with Python and Streamlit for my Cyber Security Internship Project.

**Author:** Atharva Wadhavane

## About the Project
A lot of account compromises happen because people reuse short or predictable passwords. Zero Crack is a lightweight local web app designed to address both cybersecurity awareness and password management:
- Checks how strong a password is without storing or logging anything.
- Calculates entropy in bits and gives a rough offline crack-time estimate.
- Flags passwords found in a common weak-password list (`common_passwords.txt`).
- Generates random passwords using Python's `secrets` module.

## What It Does

### Check Password
- Toggleable password masking (using CSS masking so browser password managers don't interfere).
- Checks length (8+ and 12+ characters), uppercase, lowercase, numbers, special symbols, and common leaked passwords.
- Shows a color-coded strength bar (`Weak`, `Medium`, `Strong`, `Very Strong`), entropy in bits, and estimated crack time (`Instant` to `Centuries+`).
- Lists which rules passed or failed along with simple improvement tips.

### Generate Password
- Length slider from 8 to 32 characters (defaults to 16).
- Checkboxes to include uppercase, lowercase, numbers, and special symbols.
- Uses `secrets.choice()` and `secrets.SystemRandom().shuffle()` instead of `random`.
- Displays the generated password in a copyable box along with its strength and entropy breakdown.

## Tech Stack
- Python 3
- Streamlit
- Standard library modules: `re`, `math`, `secrets`, `string`, `pathlib`

## Project Structure
```text
Zero Crack_1.1/
├── app.py                  # Main Streamlit app
├── common_passwords.txt    # Common weak passwords list
├── requirements.txt        # Streamlit dependency
└── README.md               # Project documentation
```

## Running Locally

1. Open a terminal inside the `Zero Crack_1.1` folder.
2. Install Streamlit:
   ```bash
   pip install -r requirements.txt
   ```
3. Start the app:
   ```bash
   streamlit run app.py
   ```
4. Open the local URL shown in your terminal (usually `http://localhost:8501`).
