import json
from pathlib import Path
import sys
import threading
from tkinter import filedialog
import customtkinter as ctk
from dotenv import load_dotenv

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from src.eml_parser import parse_eml_file
from src.intel_client import VirusTotalClient
from src.reporter import evaluate_risk, render_markdown_report

BG_MAIN = "#121214"
BG_PANEL = "#18181B"
BG_INPUT = "#0E0E10"
BORDER = "#27272A"
TEXT_PRIMARY = "#E4E4E7"
TEXT_MUTED = "#A1A1AA"
ACCENT = "#D97706"
ACCENT_HOVER = "#B45309"


class PhishTriageApp(ctk.CTk):
    def __init__(self) -> None:
        super().__init__()
        load_dotenv()

        ctk.set_appearance_mode("dark")
        self.title("PhishTriage")
        self.geometry("920x640")
        self.minsize(780, 540)
        self.configure(fg_color=BG_MAIN)

        self.selected_file: Path | None = None
        self.last_markdown: str = ""
        self.last_payload: dict | None = None

        self._build_ui()

    def _build_ui(self) -> None:
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)

        # Top control bar
        top_bar = ctk.CTkFrame(
            self,
            fg_color=BG_PANEL,
            border_width=1,
            border_color=BORDER,
            corner_radius=6,
        )
        top_bar.grid(row=0, column=0, padx=16, pady=(16, 10), sticky="ew")
        top_bar.grid_columnconfigure(1, weight=1)

        self.btn_browse = ctk.CTkButton(
            top_bar,
            text="Select .eml",
            width=110,
            height=34,
            corner_radius=6,
            fg_color="#27272A",
            hover_color="#3F3F46",
            text_color=TEXT_PRIMARY,
            font=("Segoe UI", 13, "bold"),
            command=self._choose_file,
        )
        self.btn_browse.grid(row=0, column=0, padx=(12, 10), pady=12)

        self.lbl_file = ctk.CTkLabel(
            top_bar,
            text="No file selected",
            anchor="w",
            text_color=TEXT_MUTED,
            font=("Consolas", 12),
        )
        self.lbl_file.grid(row=0, column=1, padx=4, pady=12, sticky="ew")

        self.chk_offline = ctk.CTkCheckBox(
            top_bar,
            text="Offline mode",
            corner_radius=4,
            border_width=1,
            fg_color=ACCENT,
            hover_color=ACCENT_HOVER,
            text_color=TEXT_PRIMARY,
            font=("Segoe UI", 12),
        )
        self.chk_offline.grid(row=0, column=2, padx=10, pady=12)

        self.chk_free_tier = ctk.CTkCheckBox(
            top_bar,
            text="VT Free Tier (15s)",
            corner_radius=4,
            border_width=1,
            fg_color=ACCENT,
            hover_color=ACCENT_HOVER,
            text_color=TEXT_PRIMARY,
            font=("Segoe UI", 12),
        )
        self.chk_free_tier.select()
        self.chk_free_tier.grid(row=0, column=3, padx=10, pady=12)

        self.btn_run = ctk.CTkButton(
            top_bar,
            text="Analyze",
            width=110,
            height=34,
            corner_radius=6,
            fg_color=ACCENT,
            hover_color=ACCENT_HOVER,
            text_color="#FFFFFF",
            font=("Segoe UI", 13, "bold"),
            command=self._start_analysis,
        )
        self.btn_run.grid(row=0, column=4, padx=(10, 12), pady=12)

        # Status & verdict strip
        status_bar = ctk.CTkFrame(
            self,
            fg_color=BG_PANEL,
            border_width=1,
            border_color=BORDER,
            corner_radius=6,
        )
        status_bar.grid(row=1, column=0, padx=16, pady=(0, 10), sticky="ew")
        status_bar.grid_columnconfigure(1, weight=1)

        self.lbl_verdict = ctk.CTkLabel(
            status_bar,
            text="VERDICT: IDLE",
            text_color=TEXT_MUTED,
            font=("Segoe UI", 13, "bold"),
        )
        self.lbl_verdict.grid(row=0, column=0, padx=14, pady=10, sticky="w")

        self.lbl_summary = ctk.CTkLabel(
            status_bar,
            text="",
            text_color=TEXT_MUTED,
            font=("Consolas", 12),
        )
        self.lbl_summary.grid(row=0, column=1, padx=10, pady=10, sticky="w")

        self.btn_export = ctk.CTkButton(
            status_bar,
            text="Export Report",
            width=120,
            height=30,
            corner_radius=6,
            fg_color="#27272A",
            hover_color="#3F3F46",
            text_color=TEXT_PRIMARY,
            font=("Segoe UI", 12),
            state="disabled",
            command=self._export_report,
        )
        self.btn_export.grid(row=0, column=2, padx=12, pady=8, sticky="e")

        # Report viewer
        self.txt_report = ctk.CTkTextbox(
            self,
            fg_color=BG_INPUT,
            border_width=1,
            border_color=BORDER,
            corner_radius=6,
            text_color=TEXT_PRIMARY,
            font=("Consolas", 12),
            wrap="word",
        )
        self.txt_report.grid(row=2, column=0, padx=16, pady=(0, 16), sticky="nsew")
        self.txt_report.configure(state="disabled")

    def _choose_file(self) -> None:
        initial_dir = ROOT_DIR / "samples" if (ROOT_DIR / "samples").exists() else ROOT_DIR
        chosen = filedialog.askopenfilename(
            initialdir=str(initial_dir),
            title="Select .eml file",
            filetypes=[("Email Message", "*.eml"), ("All Files", "*.*")],
        )
        if chosen:
            self.selected_file = Path(chosen)
            self.lbl_file.configure(text=self.selected_file.name, text_color=TEXT_PRIMARY)

    def _start_analysis(self) -> None:
        if not self.selected_file or not self.selected_file.is_file():
            self._set_report_text("Select a valid .eml file first.")
            return

        self.btn_run.configure(state="disabled", text="Running...")
        self.btn_export.configure(state="disabled")
        self.lbl_verdict.configure(text="VERDICT: SCANNING...", text_color=ACCENT)
        self.lbl_summary.configure(text="Extracting headers and querying threat intelligence...")

        offline = bool(self.chk_offline.get())
        free_tier = bool(self.chk_free_tier.get())

        thread = threading.Thread(
            target=self._run_worker,
            args=(self.selected_file, offline, free_tier),
            daemon=True,
        )
        thread.start()

    def _run_worker(self, eml_path: Path, offline: bool, free_tier: bool) -> None:
        try:
            parsed = parse_eml_file(str(eml_path))
            delay = 15.0 if (free_tier and not offline) else 0.0
            vt_client = VirusTotalClient(rate_limit_delay=delay)

            intel_results = {"ips": [], "urls": [], "hashes": []}

            for ip in parsed["network_iocs"]["originating_ips"]:
                intel = {"status": "offline"} if offline else vt_client.check_ip(ip)
                intel_results["ips"].append({"ip": ip, "intel": intel})

            for url in parsed["network_iocs"]["urls"]:
                intel = {"status": "offline"} if offline else vt_client.check_url(url)
                intel_results["urls"].append({"url": url, "intel": intel})

            for att in parsed["attachments"]:
                intel = {"status": "offline"} if offline else vt_client.check_hash(att["sha256"])
                intel_results["hashes"].append({
                    "filename": att["filename"],
                    "sha256": att["sha256"],
                    "intel": intel,
                })

            assessment = evaluate_risk(parsed, intel_results)
            md_report = render_markdown_report(eml_path.name, parsed, intel_results, assessment)

            payload = {
                "source_file": eml_path.name,
                "assessment": assessment,
                "parsed": parsed,
                "threat_intel": intel_results,
            }
            self.after(0, self._on_analysis_complete, md_report, payload, assessment, intel_results)
        except Exception as exc:
            self.after(0, self._on_analysis_error, str(exc))

    def _on_analysis_complete(self, md_report: str, payload: dict, assessment: dict, intel_results: dict) -> None:
        self.last_markdown = md_report
        self.last_payload = payload

        verdict = assessment["verdict"]
        score = assessment["risk_score"]

        if score >= 60:
            color = "#EF4444"
        elif score >= 25:
            color = "#F59E0B"
        else:
            color = "#10B981"

        self.lbl_verdict.configure(text=f"{verdict} ({score}/100)", text_color=color)
        self.lbl_summary.configure(
            text=f"IPs: {len(intel_results['ips'])}  |  URLs: {len(intel_results['urls'])}  |  Attachments: {len(intel_results['hashes'])}"
        )
        self._set_report_text(md_report)

        self.btn_run.configure(state="normal", text="Analyze")
        self.btn_export.configure(state="normal")

    def _on_analysis_error(self, error_msg: str) -> None:
        self.lbl_verdict.configure(text="ERROR", text_color="#EF4444")
        self.lbl_summary.configure(text=error_msg)
        self.btn_run.configure(state="normal", text="Analyze")

    def _set_report_text(self, content: str) -> None:
        self.txt_report.configure(state="normal")
        self.txt_report.delete("1.0", "end")
        self.txt_report.insert("1.0", content)
        self.txt_report.configure(state="disabled")

    def _export_report(self) -> None:
        if not self.last_markdown or not self.selected_file:
            return

        reports_dir = ROOT_DIR / "reports"
        reports_dir.mkdir(parents=True, exist_ok=True)
        default_name = f"{self.selected_file.stem}_report.md"

        save_path = filedialog.asksaveasfilename(
            initialdir=str(reports_dir),
            initialfile=default_name,
            defaultextension=".md",
            filetypes=[("Markdown Report", "*.md")],
        )
        if save_path:
            md_file = Path(save_path)
            md_file.write_text(self.last_markdown, encoding="utf-8")
            if self.last_payload:
                md_file.with_suffix(".json").write_text(json.dumps(self.last_payload, indent=2), encoding="utf-8")
            self.lbl_summary.configure(text=f"Saved: {md_file.name} (+ .json)")


if __name__ == "__main__":
    app = PhishTriageApp()
    app.mainloop()