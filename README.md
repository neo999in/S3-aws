# S3 User Vault (Flask + 3 IAM Users)

Flask dashboard supporting 3 AWS IAM user profiles so you can test S3 permissions live:

1. **Default (`default`)**: Read & Modify (`s3:ListBucket`, `s3:GetObject`, `s3:PutObject`, `s3:DeleteObject`)
2. **Read-Only (`readonly`)**: Read files only (`s3:ListBucket`, `s3:GetObject`)
3. **No-Access (`noaccess`)**: Cannot access anything in S3 (no policies attached / explicit Deny)

## Run Locally

1. Fill all 3 IAM users' keys and your bucket name in `.env`.
2. Install and run:
   ```powershell
   python -m venv venv
   .env\Scriptsctivate
   pip install -r requirements.txt
   python app.py
   ```
3. Open `http://127.0.0.1:5000` and switch IAM users at the top of the dashboard.
