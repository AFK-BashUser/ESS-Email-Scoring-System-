import tkinter as tk
from tkinter import ttk, messagebox, filedialog
from tkinter.scrolledtext import ScrolledText
import datetime
import traceback
import json
from analysis.whois_check import check_whois


# Import analysis and utils
from analysis.domain_utils import get_domain
from analysis.whois_check import check_whois
from analysis.dns_check import check_dns_records
from analysis.risk import calculate_risk
from utils.report import save_report_as_json

APP_TITLE = "MailGuard - Email Security Checker"

class EmailCheckerGUI:
    def __init__(self, root):
        self.root = root
        root.title(APP_TITLE)
        root.geometry("820x600")
        root.resizable(False, False)

        frm = ttk.Frame(root, padding=12)
        frm.pack(fill=tk.BOTH, expand=True)

        title = ttk.Label(frm, text=APP_TITLE, font=("Segoe UI", 16, "bold"))
        title.pack(anchor=tk.W, pady=(0,8))

        # Input area
        input_frame = ttk.Frame(frm)
        input_frame.pack(fill=tk.X, pady=(0,8))

        ttk.Label(input_frame, text="Enter email address:").pack(side=tk.LEFT)
        self.email_entry = ttk.Entry(input_frame, width=45)
        self.email_entry.pack(side=tk.LEFT, padx=(8,8))
        check_btn = ttk.Button(input_frame, text="Check", command=self.on_check)
        check_btn.pack(side=tk.LEFT)

        save_btn = ttk.Button(input_frame, text="Save Report", command=self.save_report)
        save_btn.pack(side=tk.LEFT, padx=(8,0))

        # Result summary
        summary_frame = ttk.Labelframe(frm, text="Summary")
        summary_frame.pack(fill=tk.X, pady=(6,6))

        self.score_var = tk.StringVar(value="Score: -")
        self.level_var = tk.StringVar(value="Risk Level: -")
        ttk.Label(summary_frame, textvariable=self.score_var, font=("Segoe UI", 12)).pack(anchor=tk.W, padx=8, pady=(6,0))
        ttk.Label(summary_frame, textvariable=self.level_var, font=("Segoe UI", 12)).pack(anchor=tk.W, padx=8, pady=(0,6))

        # Detailed output
        details_frame = ttk.Labelframe(frm, text="Details")
        details_frame.pack(fill=tk.BOTH, expand=True)

        self.output = ScrolledText(details_frame, wrap=tk.WORD, height=20)
        self.output.pack(fill=tk.BOTH, expand=True, padx=6, pady=6)

        # Status bar
        self.status_var = tk.StringVar(value="Ready")
        status = ttk.Label(root, textvariable=self.status_var, relief=tk.SUNKEN, anchor=tk.W)
        status.pack(fill=tk.X, side=tk.BOTTOM)

        # store last result
        self.last_result = None

    def set_status(self, text):
        self.status_var.set(text)
        self.root.update_idletasks()

    def append_output(self, text):
        self.output.insert(tk.END, text + "\n")
        self.output.see(tk.END)

    def clear_output(self):
        self.output.delete("1.0", tk.END)

    def on_check(self):
        email = self.email_entry.get().strip()
        if not email or "@" not in email:
            messagebox.showwarning("Input error", "Please enter a valid email address (example: user@example.com).")
            return

        self.clear_output()
        self.set_status("Running checks...")
        self.append_output("Analyzing: " + email)
        domain = get_domain(email)
        self.append_output("Domain: " + (domain or "Invalid"))

        try:
            self.append_output("\n-- WHOIS lookup --")
            whois_data = check_whois(domain)
            if whois_data.get("error"):
                self.append_output("WHOIS error: " + str(whois_data["error"]))
            else:
                self.append_output(f"Registrar: {whois_data.get('registrar')}")
                self.append_output(f"Creation date: {whois_data.get('creation_date')}")
                self.append_output(f"Age (days): {whois_data.get('age_days')}")

            self.append_output("\n-- DNS lookup --")
            dns_data = check_dns_records(domain)
            if dns_data.get("error"):
                self.append_output("DNS error: " + str(dns_data["error"]))
            else:
                self.append_output("MX hosts: " + (", ".join(dns_data.get("MX") or ["<none>"])))
                self.append_output("SPF: " + (dns_data.get("SPF") or "<not found>"))
                self.append_output("DMARC: " + (dns_data.get("DMARC") or "<not found>"))

            self.append_output("\n-- Risk scoring --")
            risk = calculate_risk(whois_data, dns_data)
            self.append_output("Score: " + str(risk["score"]))
            self.append_output("Risk Level: " + risk["level"])
            if risk["reasons"]:
                self.append_output("Reasons:")
                for r in risk["reasons"]:
                    self.append_output("  - " + r)

            # store result for saving
            result_obj = {
                "timestamp_utc": datetime.datetime.utcnow().isoformat() + "Z",
                "email": email,
                "domain": domain,
                "whois": whois_data,
                "dns": dns_data,
                "risk": risk
            }
            self.last_result = result_obj

            # update summary
            self.score_var.set(f"Score: {risk['score']}")
            self.level_var.set(f"Risk Level: {risk['level']}")

            self.set_status("Finished")
        except Exception as e:
            tb = traceback.format_exc()
            self.append_output("Unexpected error:\n" + tb)
            self.set_status("Error")
            messagebox.showerror("Error", "An unexpected error occurred. See details in output.")

    def save_report(self):
        if not self.last_result:
            messagebox.showinfo("No results", "Run a check first, then save the report.")
            return
        f = filedialog.asksaveasfilename(defaultextension=".json", filetypes=[("JSON files", "*.json")], title="Save report")
        if not f:
            return
        try:
            save_report_as_json(self.last_result, f)
            messagebox.showinfo("Saved", f"Report saved to: {f}")
        except Exception as e:
            messagebox.showerror("Save error", str(e))
