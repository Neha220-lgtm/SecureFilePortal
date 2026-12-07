import requests
from flask import current_app


class VirusTotalService:

    REQUEST_TIMEOUT = 10

    @staticmethod
    def _get_api_key():
        key = (current_app.config.get("VT_API_KEY") or "").strip()
        if not key or "replace_with" in key:
            return ""
        return key

    @staticmethod
    def scan(sha256):
        api_key = VirusTotalService._get_api_key()
        if not api_key:
            return {
                "found": False,
                "success": False,
                "message": "VirusTotal API key not configured."
            }

        url = f"https://www.virustotal.com/api/v3/files/{sha256}"
        headers = {"x-apikey": api_key}

        try:
            response = requests.get(url, headers=headers, timeout=VirusTotalService.REQUEST_TIMEOUT)

            if response.status_code == 200:
                data = response.json()
                stats = data["data"]["attributes"]["last_analysis_stats"]
                return {
                    "found": True,
                    "success": True,
                    "malicious": stats.get("malicious", 0),
                    "suspicious": stats.get("suspicious", 0),
                    "undetected": stats.get("undetected", 0),
                    "harmless": stats.get("harmless", 0)
                }

            elif response.status_code == 404:
                return {
                    "found": False,
                    "success": False,
                    "message": "File not found on VirusTotal."
                }

            return {
                "found": False,
                "success": False,
                "message": f"VirusTotal Error {response.status_code}"
            }

        except Exception as e:
            return {
                "found": False,
                "success": False,
                "message": str(e)
            }

    @staticmethod
    def upload_file(filepath):
        api_key = VirusTotalService._get_api_key()
        if not api_key:
            return {
                "success": False,
                "message": "VirusTotal API key not configured."
            }

        url = "https://www.virustotal.com/api/v3/files"
        headers = {"x-apikey": api_key}

        try:
            with open(filepath, "rb") as f:
                files = {"file": f}
                response = requests.post(
                    url,
                    headers=headers,
                    files=files,
                    timeout=VirusTotalService.REQUEST_TIMEOUT
                )

            if response.status_code == 200:
                data = response.json()
                return {
                    "success": True,
                    "analysis_id": data["data"]["id"]
                }

            return {
                "success": False,
                "message": f"VirusTotal upload failed ({response.status_code})"
            }
        except Exception as e:
            return {
                "success": False,
                "message": str(e)
            }

    @staticmethod
    def get_analysis(analysis_id):
        api_key = VirusTotalService._get_api_key()
        if not api_key:
            return {
                "success": False,
                "message": "VirusTotal API key not configured."
            }

        url = f"https://www.virustotal.com/api/v3/analyses/{analysis_id}"
        headers = {"x-apikey": api_key}

        try:
            response = requests.get(
                url,
                headers=headers,
                timeout=VirusTotalService.REQUEST_TIMEOUT
            )

            if response.status_code != 200:
                return {
                    "success": False,
                    "message": "Unable to fetch analysis."
                }

            data = response.json()
            attributes = data["data"]["attributes"]
            status = attributes.get("status")

            if status != "completed":
                return {
                    "success": False,
                    "message": "Analysis still running."
                }

            stats = attributes["stats"]
            return {
                "success": True,
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "undetected": stats.get("undetected", 0),
                "harmless": stats.get("harmless", 0)
            }
        except Exception as e:
            return {
                "success": False,
                "message": str(e)
            }
