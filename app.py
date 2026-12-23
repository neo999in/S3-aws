import os
import re
from flask import Flask, jsonify, render_template, request
from dotenv import load_dotenv
import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

load_dotenv()

app = Flask(__name__)

BUCKET = os.getenv("S3_BUCKET_NAME")
AWS_REGION = os.getenv("AWS_REGION", "ap-south-1")

IAM_PROFILES = {
    "default": {
        "id": "default",
        "label": "Default IAM User",
        "permissions": "Read & Modify (List, Upload, Create Folder, Delete, Pre-Sign)",
        "key_env": "AWS_ACCESS_KEY_ID",
        "secret_env": "AWS_SECRET_ACCESS_KEY",
    },
    "readonly": {
        "id": "readonly",
        "label": "Read-Only IAM User",
        "permissions": "Read Only (List & Read Files / Pre-Sign; Modify Blocked)",
        "key_env": "AWS_READONLY_ACCESS_KEY_ID",
        "secret_env": "AWS_READONLY_SECRET_ACCESS_KEY",
    },
    "noaccess": {
        "id": "noaccess",
        "label": "No-Access IAM User",
        "permissions": "No Access (All S3 Actions Denied)",
        "key_env": "AWS_NOACCESS_ACCESS_KEY_ID",
        "secret_env": "AWS_NOACCESS_SECRET_ACCESS_KEY",
    },
}

_client_cache = {}


def is_placeholder(val: str) -> bool:
    if not val:
        return True
    lower = val.strip().lower()
    return lower.startswith("your_") or lower == ""


def get_active_profile_id() -> str:
    profile = (
        request.headers.get("X-IAM-Profile")
        or request.args.get("profile")
        or "default"
    ).strip().lower()
    return profile if profile in IAM_PROFILES else "default"


def get_s3_client(profile_id: str):
    if not BUCKET or is_placeholder(BUCKET):
        raise ValueError("S3_BUCKET_NAME is not set in .env")

    cfg = IAM_PROFILES[profile_id]
    access_key = os.getenv(cfg["key_env"], "").strip()
    secret_key = os.getenv(cfg["secret_env"], "").strip()

    if is_placeholder(access_key) or is_placeholder(secret_key):
        raise ValueError(
            f'Credentials for "{cfg["label"]}" are missing in .env '
            f'({cfg["key_env"]} / {cfg["secret_env"]}).'
        )

    cache_key = (profile_id, access_key)
    if cache_key not in _client_cache:
        _client_cache[cache_key] = boto3.client(
            "s3",
            region_name=AWS_REGION,
            aws_access_key_id=access_key,
            aws_secret_access_key=secret_key,
            config=Config(signature_version="s3v4"),
        )
    return _client_cache[cache_key]


def format_aws_error(err: Exception, profile_id: str):
    label = IAM_PROFILES[profile_id]["label"]
    if isinstance(err, ClientError):
        code = err.response.get("Error", {}).get("Code", "ClientError")
        msg = err.response.get("Error", {}).get("Message", str(err))
        http_status = err.response.get("ResponseMetadata", {}).get("HTTPStatusCode", 500)
        status = 403 if code in ("AccessDenied", "403") or http_status == 403 else 500
        return jsonify({"error": f"[{label}] AWS {code}: {msg}", "code": code}), status
    return jsonify({"error": f"[{label}] {str(err)}"}), 500


def sanitize_user_id(raw: str = "") -> str:
    cleaned = re.sub(r"[^a-z0-9-_]", "-", raw.strip().lower())
    cleaned = re.sub(r"-+", "-", cleaned).strip("-")
    return cleaned


@app.route("/")
def index():
    return render_template("index.html")


@app.get("/api/iam-profiles")
def get_iam_profiles():
    profiles = []
    for pid, cfg in IAM_PROFILES.items():
        configured = not is_placeholder(os.getenv(cfg["key_env"], "")) and not is_placeholder(
            os.getenv(cfg["secret_env"], "")
        )
        profiles.append(
            {
                "id": pid,
                "label": cfg["label"],
                "permissions": cfg["permissions"],
                "configured": configured,
            }
        )
    return jsonify({"profiles": profiles})


# 1. List all existing user folders under "users/"
@app.get("/api/users")
def list_users():
    profile_id = get_active_profile_id()
    try:
        s3 = get_s3_client(profile_id)
        response = s3.list_objects_v2(
            Bucket=BUCKET,
            Prefix="users/",
            Delimiter="/",
        )
        prefixes = response.get("CommonPrefixes", [])
        users = [
            entry["Prefix"].removeprefix("users/").rstrip("/")
            for entry in prefixes
        ]
        return jsonify({"users": users, "profile": profile_id})
    except (ValueError, BotoCoreError, ClientError) as err:
        return format_aws_error(err, profile_id)


# 2. Create a user and initialize their S3 folder prefix ("users/<userId>/")
@app.post("/api/users")
def create_user():
    profile_id = get_active_profile_id()
    try:
        s3 = get_s3_client(profile_id)
        data = request.get_json(silent=True) or {}
        user_id = sanitize_user_id(data.get("userId", ""))
        if not user_id:
            return jsonify({"error": "Enter a valid username."}), 400

        folder_key = f"users/{user_id}/"
        s3.put_object(Bucket=BUCKET, Key=folder_key, Body=b"")
        return jsonify({"userId": user_id, "folderKey": folder_key, "profile": profile_id}), 201
    except (ValueError, BotoCoreError, ClientError) as err:
        return format_aws_error(err, profile_id)


# 3. List files inside a specific user's S3 folder (metadata only)
@app.get("/api/users/<user_id>/files")
def list_user_files(user_id):
    profile_id = get_active_profile_id()
    try:
        s3 = get_s3_client(profile_id)
        safe_user = sanitize_user_id(user_id)
        prefix = f"users/{safe_user}/"

        response = s3.list_objects_v2(Bucket=BUCKET, Prefix=prefix)
        files = []
        for item in response.get("Contents", []):
            key = item["Key"]
            if key == prefix:
                continue
            files.append(
                {
                    "key": key,
                    "name": key[len(prefix):],
                    "size": item["Size"],
                    "lastModified": item["LastModified"].isoformat(),
                }
            )
        return jsonify({"userId": safe_user, "prefix": prefix, "files": files, "profile": profile_id})
    except (ValueError, BotoCoreError, ClientError) as err:
        return format_aws_error(err, profile_id)


# 4. Upload a file into "users/<userId>/<fileName>" (requires PutObject)
@app.post("/api/users/<user_id>/upload")
def upload_file(user_id):
    profile_id = get_active_profile_id()
    try:
        s3 = get_s3_client(profile_id)
        safe_user = sanitize_user_id(user_id)
        uploaded = request.files.get("file")

        if not safe_user or not uploaded or not uploaded.filename:
            return jsonify({"error": "Valid userId and file are required."}), 400

        safe_file_name = os.path.basename(uploaded.filename)
        key = f"users/{safe_user}/{safe_file_name}"
        content_type = uploaded.mimetype or "application/octet-stream"

        s3.upload_fileobj(
            uploaded.stream,
            BUCKET,
            key,
            ExtraArgs={"ContentType": content_type},
        )
        return jsonify({"key": key, "fileName": safe_file_name, "profile": profile_id}), 201
    except (ValueError, BotoCoreError, ClientError) as err:
        return format_aws_error(err, profile_id)


# 5. Delete a file inside "users/<userId>/<fileName>" (requires DeleteObject)
@app.delete("/api/users/<user_id>/files")
def delete_file(user_id):
    profile_id = get_active_profile_id()
    try:
        s3 = get_s3_client(profile_id)
        safe_user = sanitize_user_id(user_id)
        safe_file_name = os.path.basename(request.args.get("file", ""))

        if not safe_user or not safe_file_name:
            return jsonify({"error": "userId and file query param are required."}), 400

        key = f"users/{safe_user}/{safe_file_name}"
        s3.delete_object(Bucket=BUCKET, Key=key)
        return jsonify({"deleted": key, "fileName": safe_file_name, "profile": profile_id})
    except (ValueError, BotoCoreError, ClientError) as err:
        return format_aws_error(err, profile_id)


# 6. Create a pre-signed GET URL on demand (defaults to 30 seconds; requires GetObject)
@app.get("/api/users/<user_id>/download-url")
def create_presigned_url(user_id):
    profile_id = get_active_profile_id()
    try:
        s3 = get_s3_client(profile_id)
        safe_user = sanitize_user_id(user_id)
        safe_file_name = os.path.basename(request.args.get("file", ""))

        if not safe_user or not safe_file_name:
            return jsonify({"error": "userId and file query param are required."}), 400

        try:
            raw_expiry = int(request.args.get("expiresIn", 30))
        except ValueError:
            raw_expiry = 30
        expires_in = raw_expiry if 5 <= raw_expiry <= 3600 else 30

        mode = "download" if request.args.get("mode") == "download" else "preview"
        key = f"users/{safe_user}/{safe_file_name}"
        safe_header_name = re.sub(r'["\r\n]', "", safe_file_name)

        # Verify the active IAM user actually has s3:GetObject access before signing
        s3.head_object(Bucket=BUCKET, Key=key)

        params = {"Bucket": BUCKET, "Key": key}
        if mode == "download":
            params["ResponseContentDisposition"] = f'attachment; filename="{safe_header_name}"'

        download_url = s3.generate_presigned_url(
            "get_object",
            Params=params,
            ExpiresIn=expires_in,
        )

        return jsonify(
            {
                "downloadUrl": download_url,
                "key": key,
                "fileName": safe_file_name,
                "expiresInSeconds": expires_in,
                "mode": mode,
                "profile": profile_id,
            }
        )
    except (ValueError, BotoCoreError, ClientError) as err:
        return format_aws_error(err, profile_id)


if __name__ == "__main__":
    port = int(os.getenv("PORT", 5000))
    app.run(host="127.0.0.1", port=port, debug=True)
