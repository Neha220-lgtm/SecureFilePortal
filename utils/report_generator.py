from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.enums import TA_CENTER
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle
)
import os


from flask import current_app


class ReportGenerator:

    @staticmethod
    def generate(upload):

        reports_folder = current_app.config.get("REPORTS_FOLDER", "reports")
        os.makedirs(reports_folder, exist_ok=True)

        filename = f"Report_{upload.id}.pdf"
        filepath = os.path.join(reports_folder, filename)

        doc = SimpleDocTemplate(
            filepath,
            rightMargin=30,
            leftMargin=30,
            topMargin=30,
            bottomMargin=30
        )

        styles = getSampleStyleSheet()
        story = []

        # ===========================
        # TITLE
        # ===========================

        title_style = styles["Title"]
        title_style.alignment = TA_CENTER
        title_style.textColor = colors.white

        title_table = Table(
            [[Paragraph("Secure File Portal<br/>Malware Analysis Report", title_style)]],
            colWidths=[520]
        )

        title_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#0D47A1")),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 18),
            ("TOPPADDING", (0, 0), (-1, -1), 18),
            ("ALIGN", (0, 0), (-1, -1), "CENTER")
        ]))

        story.append(title_table)
        story.append(Spacer(1, 20))

        # ===========================
        # EXECUTIVE SUMMARY
        # ===========================

        story.append(
            Paragraph(
                "<b><font color='#0D47A1' size='16'>Executive Summary</font></b>",
                styles["Heading2"]
            )
        )

        if upload.risk_level == "Safe":
            risk_color = "#2E7D32"
        elif upload.risk_level == "Suspicious":
            risk_color = "#EF6C00"
        else:
            risk_color = "#C62828"

        summary_data = [

            ["Status", upload.status],

            ["Risk Level",
             f"<font color='{risk_color}'><b>{upload.risk_level}</b></font>"],

            ["Threat Score",
             f"{upload.threat_score}/100"],

            ["Cloud Scan",
             "Completed" if upload.vt_found else "Not Available"]

        ]

        summary_table = Table(summary_data, colWidths=[160, 330])

        summary_table.setStyle(TableStyle([

            ("GRID", (0,0), (-1,-1), 0.5, colors.grey),

            ("BACKGROUND", (0,0), (0,-1), colors.HexColor("#E3F2FD")),

            ("BACKGROUND", (1,0), (1,-1), colors.white),

            ("BOTTOMPADDING",(0,0),(-1,-1),8),

            ("TOPPADDING",(0,0),(-1,-1),8)

        ]))

        story.append(summary_table)
        story.append(Spacer(1,20))
        # ==============================
        # VirusTotal Analysis
        # ==============================

        story.append(
            Paragraph(
                "<font color='darkblue'><b>VirusTotal Cloud Analysis</b></font>",
                styles["Heading2"]
            )
        )

        story.append(
            Paragraph(
                f"<b>Cloud Scan:</b> {'Completed' if upload.vt_found else 'Not Available'}",
                styles["Normal"]
            )
        )

        story.append(
            Paragraph(
                f"<b>Malicious Engines:</b> {upload.vt_malicious}",
                styles["Normal"]
            )
        )

        story.append(
            Paragraph(
                f"<b>Suspicious Engines:</b> {upload.vt_suspicious}",
                styles["Normal"]
            )
        )

        story.append(
            Paragraph(
                f"<b>Undetected:</b> {upload.vt_undetected}",
                styles["Normal"]
            )
        )

        story.append(
            Paragraph(
                f"<b>Harmless:</b> {upload.vt_harmless}",
                styles["Normal"]
            )
        )

        story.append(Spacer(1,20))

# ==============================
# Footer
# ==============================

        story.append(
            Paragraph(
                "<font color='grey'><i>"
                "This report was generated automatically by Secure File Portal.<br/>"
                "It is intended for educational and security analysis purposes only."
                "</i></font>",
                styles["Italic"]
            )
        )

        # ===========================
        # FILE INFORMATION
        # ===========================

        story.append(
            Paragraph(
                "<b><font color='#0D47A1' size='16'>File Information</font></b>",
                styles["Heading2"]
            )
        )

        file_data = [

            ["Original File", upload.original_filename],

            ["Stored File", upload.stored_filename],

            ["SHA-256", upload.sha256_hash],

            ["File Size", f"{upload.file_size} Bytes"],

            ["MIME Type", upload.mime_type],

            ["Uploaded At", str(upload.upload_time)]

        ]

        file_table = Table(file_data, colWidths=[160,330])

        file_table.setStyle(TableStyle([

            ("GRID",(0,0),(-1,-1),0.5,colors.grey),

            ("BACKGROUND",(0,0),(0,-1),colors.HexColor("#F5F5F5")),

            ("BOTTOMPADDING",(0,0),(-1,-1),8),

            ("TOPPADDING",(0,0),(-1,-1),8)

        ]))

        story.append(file_table)
        story.append(Spacer(1,20))
                # ===========================
        # MALWARE ANALYSIS
        # ===========================

        story.append(
            Paragraph(
                "<b><font color='#0D47A1' size='16'>Malware Analysis</font></b>",
                styles["Heading2"]
            )
        )

        malware_data = [

            ["Overall Verdict",
             f"<font color='{risk_color}'><b>{upload.risk_level}</b></font>"],

            ["Threat Score",
             f"{upload.threat_score}/100"],

            ["Scan Details",
             upload.scan_details],

            ["MITRE ATT&CK",
             upload.mitre_attack if upload.mitre_attack else "Not Available"]

        ]

        malware_table = Table(
            malware_data,
            colWidths=[160,330]
        )

        malware_table.setStyle(TableStyle([

            ("GRID",(0,0),(-1,-1),0.5,colors.grey),

            ("BACKGROUND",(0,0),(0,-1),colors.HexColor("#FFF3E0")),

            ("BOTTOMPADDING",(0,0),(-1,-1),8),

            ("TOPPADDING",(0,0),(-1,-1),8)

        ]))

        story.append(malware_table)
        story.append(Spacer(1,20))

        # ===========================
        # VIRUSTOTAL
        # ===========================

        story.append(
            Paragraph(
                "<b><font color='#0D47A1' size='16'>VirusTotal Cloud Intelligence</font></b>",
                styles["Heading2"]
            )
        )

        detection_ratio = (
            f"{upload.vt_malicious}/"
            f"{upload.vt_malicious + upload.vt_suspicious + upload.vt_undetected + upload.vt_harmless}"
        )

        vt_data = [

            ["Cloud Scan",
             "Completed" if upload.vt_found else "Not Available"],

            ["Malicious Engines",
             str(upload.vt_malicious)],

            ["Suspicious Engines",
             str(upload.vt_suspicious)],

            ["Undetected",
             str(upload.vt_undetected)],

            ["Harmless",
             str(upload.vt_harmless)],

            ["Detection Ratio",
             detection_ratio]

        ]

        vt_table = Table(
            vt_data,
            colWidths=[160,330]
        )

        vt_table.setStyle(TableStyle([

            ("GRID",(0,0),(-1,-1),0.5,colors.grey),

            ("BACKGROUND",(0,0),(0,-1),colors.HexColor("#E8F5E9")),

            ("BOTTOMPADDING",(0,0),(-1,-1),8),

            ("TOPPADDING",(0,0),(-1,-1),8)

        ]))

        story.append(vt_table)
        story.append(Spacer(1,20))

        # ===========================
        # SECURITY RECOMMENDATIONS
        # ===========================

        story.append(
            Paragraph(
                "<b><font color='#0D47A1' size='16'>Security Recommendations</font></b>",
                styles["Heading2"]
            )
        )

        if upload.risk_level == "Safe":

            recommendation = """
            <b>✔ File appears safe.</b><br/><br/>
            • No suspicious indicators detected.<br/>
            • Continue normal usage.<br/>
            • Keep antivirus updated.<br/>
            • Verify downloaded files regularly.
            """

        elif upload.risk_level == "Suspicious":
            recommendation = """
            <b>⚠ Suspicious file detected.</b><br/><br/>
            • Avoid opening the file until verified.<br/>
            • Review the detected indicators carefully.<br/>
            • Scan the file using multiple antivirus engines.<br/>
            • Keep the file quarantined if necessary.
            """
        else:
            recommendation = """
            <b>ℹ Review scan details.</b><br/><br/>
            • File status requires manual review.<br/>
            • Verify file origin before opening.
            """
        story.append(
            Paragraph(
                recommendation,
                styles["BodyText"]
            )
        )

        story.append(Spacer(1,20))    
        doc.build(story)

        return filepath