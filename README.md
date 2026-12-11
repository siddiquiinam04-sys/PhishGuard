
# 🛡️ PhishGuard – Phishing URL Detection System

PhishGuard is a Python-based cybersecurity project that analyzes URLs to identify potential phishing threats using rule-based detection and VirusTotal threat intelligence.

## 🚀 Features

- URL validation
- Suspicious keyword detection
- IP address detection
- HTTP security check
- URL length analysis
- Suspicious hostname detection
- Risk score calculation (0–100)
- VirusTotal API integration
- SQLite scan history
- CSV report download
- Interactive Streamlit dashboard

## 🛠️ Technologies Used

- Python
- Streamlit
- Pandas
- SQLite
- Requests
- VirusTotal API

## 📂 Project Structure

```text
phishing-url-detector/
│
├── app.py
├── detector.py
├── database.py
├── virustotal.py
├── test_detector.py
├── test_cases.py
├── test_virustotal.py
├── test_database_vt.py
├── requirements.txt
├── .env.example
├── .gitignore
└── README.md
```

## ⚙️ Installation

### 1. Clone the repository

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
```

### 2. Open the project folder

```bash
cd phishing-url-detector
```

### 3. Create a virtual environment

```bash
python -m venv .venv
```

### 4. Activate the environment

Windows:

```powershell
.venv\Scripts\Activate.ps1
```

### 5. Install dependencies

```bash
pip install -r requirements.txt
```

### 6. Configure VirusTotal API

Create a `.env` file in the project folder:

```env
VT_API_KEY=your_virustotal_api_key
```

Never upload your real API key to GitHub.

### 7. Run the application

```bash
python -m streamlit run app.py
```

## 📊 Risk Classification

| Risk Score | Classification |
|---|---|
| 0–34 | Low Risk |
| 35–69 | Suspicious |
| 70–100 | High Risk |

## 🔍 How It Works

1. User enters a URL.
2. PhishGuard validates the URL.
3. The local detection engine checks suspicious characteristics.
4. A risk score is calculated.
5. VirusTotal retrieves an existing URL report.
6. Scan results are stored in SQLite.
7. Results are displayed on the Streamlit dashboard.

## ⚠️ Disclaimer

PhishGuard is an educational cybersecurity project. Its heuristic analysis and VirusTotal reports do not guarantee that a URL is safe or malicious. VirusTotal results depend on available reports and detection engines.

## 👨‍💻 Author

Cybersecurity Student | Python Developer

## 📌 Project Type

Cybersecurity Mini Project – Phishing URL Detection
