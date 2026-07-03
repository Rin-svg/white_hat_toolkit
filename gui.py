#!/usr/bin/env python3
"""
WhiteHat Toolkit — Interface graphique style "Matrix" (terminal noir, texte vert).
Necessite customtkinter (pip install customtkinter).

Lancement : python3 gui.py
"""
import json
import random
import string
import threading
import tkinter as tk
from tkinter import filedialog
import customtkinter as ctk

from whitehat_toolkit.modules import (
    ioc_analysis, log_analysis, network_analysis, email_phishing, malware_triage,
    recon, dns_analysis, web_security, osint, mitre_attack, secrets_scan,
    encode_decode, ai_assistant, report,
)

MATRIX_GREEN = "#00FF41"
MATRIX_DARK_GREEN = "#003B00"
BG_BLACK = "#000000"
PANEL_BLACK = "#0a0e0a"
FONT_MONO = ("Consolas", 13)
FONT_MONO_BOLD = ("Consolas", 14, "bold")

MATRIX_CHARS = string.ascii_uppercase + string.digits + "アイウエオカキクケコサシスセソ"


class MatrixRain(tk.Canvas):
    """Bandeau d'animation 'pluie Matrix' (caracteres verts qui tombent)."""

    def __init__(self, master, width=900, height=90, **kwargs):
        super().__init__(master, width=width, height=height, bg=BG_BLACK,
                          highlightthickness=0, **kwargs)
        self.width = width
        self.height = height
        self.font_size = 14
        self.columns = max(1, width // self.font_size)
        self.drops = [random.randint(-20, 0) for _ in range(self.columns)]
        self._running = True
        self._animate()

    def _animate(self):
        if not self._running:
            return
        self.delete("all")
        for i, y in enumerate(self.drops):
            x = i * self.font_size
            char = random.choice(MATRIX_CHARS)
            self.create_text(x, y * self.font_size, text=char, fill=MATRIX_GREEN,
                              font=("Consolas", self.font_size), anchor="nw")
            # traine plus sombre derriere la tete
            if y > 0:
                trail_char = random.choice(MATRIX_CHARS)
                self.create_text(x, (y - 1) * self.font_size, text=trail_char,
                                  fill=MATRIX_DARK_GREEN, font=("Consolas", self.font_size), anchor="nw")
            if y * self.font_size > self.height and random.random() > 0.95:
                self.drops[i] = 0
            else:
                self.drops[i] += 1
        self.after(70, self._animate)

    def stop(self):
        self._running = False


class WhiteHatApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        ctk.set_appearance_mode("dark")
        self.title("WHITEHAT TOOLKIT — MATRIX TERMINAL")
        self.geometry("1180x760")
        self.configure(fg_color=BG_BLACK)

        self.last_sections = {}  # pour le rapport/IA cumulatif

        self._build_layout()
        self._print_banner()

    # ---------- Construction de l'interface ----------
    def _build_layout(self):
        self.matrix_header = MatrixRain(self, width=1180, height=80)
        self.matrix_header.pack(side="top", fill="x")

        body = ctk.CTkFrame(self, fg_color=BG_BLACK)
        body.pack(side="top", fill="both", expand=True)

        # Sidebar
        sidebar = ctk.CTkScrollableFrame(body, fg_color=PANEL_BLACK, width=230,
                                          border_color=MATRIX_GREEN, border_width=1)
        sidebar.pack(side="left", fill="y", padx=(6, 3), pady=6)

        actions = [
            ("📡 IOC - Extraire", self.action_ioc),
            ("🪵 Logs SSH", self.action_logs_ssh),
            ("🌐 Logs Web", self.action_logs_web),
            ("📦 PCAP", self.action_pcap),
            ("✉️  Email phishing", self.action_email),
            ("🧬 Triage fichier", self.action_triage),
            ("🛰️  Recon autorisée", self.action_recon),
            ("🧭 DNS exfiltration", self.action_dns),
            ("🔒 En-têtes HTTP", self.action_web_headers),
            ("🪪 Décoder JWT", self.action_jwt),
            ("🔎 OSINT sous-domaines", self.action_osint),
            ("🗝️  Scan secrets", self.action_secrets),
            ("🔁 Décoder base64/hex", self.action_decode),
            ("🎯 Mapping ATT&CK", self.action_attack),
            ("🤖 Assistant IA (Claude)", self.action_ai),
            ("📄 Générer rapport", self.action_report),
            ("🧹 Effacer écran", self.clear_terminal),
        ]
        for label, cmd in actions:
            ctk.CTkButton(sidebar, text=label, command=cmd, anchor="w",
                          fg_color=PANEL_BLACK, hover_color=MATRIX_DARK_GREEN,
                          text_color=MATRIX_GREEN, border_color=MATRIX_GREEN,
                          border_width=1, font=FONT_MONO).pack(fill="x", pady=3, padx=4)

        # Terminal de sortie
        right = ctk.CTkFrame(body, fg_color=BG_BLACK)
        right.pack(side="left", fill="both", expand=True, padx=(3, 6), pady=6)

        self.status_label = ctk.CTkLabel(right, text="STATUT : EN ATTENTE",
                                          text_color=MATRIX_GREEN, font=FONT_MONO_BOLD,
                                          anchor="w")
        self.status_label.pack(fill="x", padx=4, pady=(0, 4))

        self.terminal = ctk.CTkTextbox(right, fg_color=BG_BLACK, text_color=MATRIX_GREEN,
                                        font=FONT_MONO, border_color=MATRIX_GREEN,
                                        border_width=1, wrap="word")
        self.terminal.pack(fill="both", expand=True)
        self.terminal.configure(state="disabled")

    # ---------- Helpers terminal ----------
    def _print_banner(self):
        banner = r"""
 __      ___     _ _       _   _       _   _____           _ _    _ _
 \ \    / / |   (_) |     | | | |     | | |_   _|         | | |  (_) |
  \ \  / /| |__  _| |_ ___| |_| | __ _| |_  | |  ___   ___ | | | ___| |_
   \ \/ / | '_ \| | __/ _ \ __| |/ _` | __| | | / _ \ / _ \| | |/ / | __|
    \  /  | | | | | ||  __/ |_| | (_| | |_ _| || (_) | (_) | |   <| | |_
     \/   |_| |_|_|\__\___|\__|_|\__,_|\__|_____\___/ \___/|_|_|\_\_|\__|

      Boite a outils defensive - usage legal et autorise uniquement
      Toutes les actions sensibles (recon) sont journalisees et confirmees
"""
        self._write(banner)

    def _write(self, text, tag=None):
        self.terminal.configure(state="normal")
        self.terminal.insert("end", text + "\n")
        self.terminal.see("end")
        self.terminal.configure(state="disabled")

    def _write_json(self, data):
        self._write(json.dumps(data, indent=2, ensure_ascii=False, default=str))

    def clear_terminal(self):
        self.terminal.configure(state="normal")
        self.terminal.delete("1.0", "end")
        self.terminal.configure(state="disabled")
        self._print_banner()

    def _set_status(self, text):
        self.status_label.configure(text=f"STATUT : {text}")

    def _run_async(self, label, fn, *args, store_key=None, **kwargs):
        """Execute fn(*args) dans un thread pour ne pas geler l'UI, puis affiche le resultat."""
        self._set_status(f"EXECUTION: {label}...")
        self._write(f"\n>>> {label}\n[en cours...]")

        def worker():
            try:
                result = fn(*args, **kwargs)
            except Exception as e:
                result = {"error": str(e)}
            def done():
                self._write_json(result)
                self._set_status("PRET")
                if store_key:
                    self.last_sections[store_key] = result
            self.after(0, done)

        threading.Thread(target=worker, daemon=True).start()

    def _ask_file(self, title="Choisir un fichier"):
        return filedialog.askopenfilename(title=title)

    def _ask_text(self, prompt_text):
        dialog = ctk.CTkInputDialog(text=prompt_text, title="WhiteHat Toolkit")
        return dialog.get_input()

    # ---------- Actions ----------
    def action_ioc(self):
        path = self._ask_file("Fichier texte contenant des IOC")
        if not path:
            return
        text = open(path, encoding="utf-8", errors="ignore").read()
        self._run_async("Analyse IOC", ioc_analysis.analyze_text, text, store_key="IOC")

    def action_logs_ssh(self):
        path = self._ask_file("Fichier auth.log (SSH)")
        if not path:
            return
        self._run_async("Logs SSH - brute force", log_analysis.analyze_ssh_auth_log, path,
                         store_key="Logs SSH")

    def action_logs_web(self):
        path = self._ask_file("Fichier access.log (web)")
        if not path:
            return
        self._run_async("Logs Web - scan/recon", log_analysis.analyze_web_access_log, path,
                         store_key="Logs Web")

    def action_pcap(self):
        path = self._ask_file("Fichier .pcap")
        if not path:
            return
        self._run_async("Analyse PCAP", network_analysis.analyze_pcap, path, store_key="PCAP")

    def action_email(self):
        path = self._ask_file("Fichier .eml")
        if not path:
            return
        self._run_async("Analyse email/phishing", email_phishing.analyze_eml, path,
                         store_key="Email")

    def action_triage(self):
        path = self._ask_file("Fichier suspect à trier (analyse statique)")
        if not path:
            return
        self._run_async("Triage statique", malware_triage.triage_file, path, store_key="Triage")

    def action_recon(self):
        target = self._ask_text("Cible à scanner (doit figurer dans le fichier de scope) :")
        if not target:
            return
        scope_path = self._ask_file("Fichier de scope (cibles autorisées)")
        if not scope_path:
            return
        confirm = self._ask_text("Tape exactement: JE CONFIRME ÊTRE AUTORISÉ")
        confirmed = (confirm == "JE CONFIRME ÊTRE AUTORISÉ")
        if not confirmed:
            self._write("Scan annulé : confirmation non reçue.")
            return
        self._run_async("Recon autorisée", recon.scan_target, target, scope_path,
                         None, 1.0, "gui-user", True, store_key="Recon")

    def action_dns(self):
        path = self._ask_file("Fichier de log DNS")
        if not path:
            return
        self._run_async("Analyse DNS", dns_analysis.analyze_dns_log, path, store_key="DNS")

    def action_web_headers(self):
        url = self._ask_text("URL à vérifier (https://...) :")
        if not url:
            return
        self._run_async("En-têtes de sécurité HTTP", web_security.check_security_headers, url,
                         store_key="Web Headers")

    def action_jwt(self):
        token = self._ask_text("Colle le token JWT :")
        if not token:
            return
        self._run_async("Décodage JWT", web_security.decode_jwt, token, store_key="JWT")

    def action_osint(self):
        domain = self._ask_text("Domaine cible (ex: example.com) :")
        if not domain:
            return
        self._run_async("OSINT - sous-domaines (crt.sh)", osint.enumerate_subdomains_crtsh, domain,
                         store_key="OSINT")

    def action_secrets(self):
        path = filedialog.askdirectory(title="Dossier à scanner") or self._ask_file("Ou choisis un fichier")
        if not path:
            return
        self._run_async("Scan de secrets", secrets_scan.scan_path, path, store_key="Secrets")

    def action_decode(self):
        data = self._ask_text("Donnée encodée à décoder (base64/hex/URL) :")
        if not data:
            return
        self._run_async("Décodage auto", encode_decode.auto_decode, data, store_key="Decode")

    def action_attack(self):
        if not self.last_sections:
            self._write("Aucune analyse en mémoire. Lance d'abord une autre action.")
            return
        result = mitre_attack.summarize_report_dict(self.last_sections)
        self._write(">>> Mapping MITRE ATT&CK sur les analyses en mémoire")
        self._write_json(result)

    def action_ai(self):
        prompt = self._ask_text("Question pour l'assistant IA (Claude) :")
        if not prompt:
            return
        self._run_async("Assistant IA (Claude)", ai_assistant.ask, prompt)

    def action_report(self):
        if not self.last_sections:
            self._write("Aucune analyse en mémoire pour générer un rapport.")
            return
        content = report.render_markdown("Rapport d'analyse WhiteHat Toolkit", self.last_sections)
        path = filedialog.asksaveasfilename(defaultextension=".md", initialfile="rapport_whitehat.md")
        if not path:
            return
        report.save_report(content, path)
        self._write(f">>> Rapport sauvegardé : {path}")


def main():
    app = WhiteHatApp()
    app.mainloop()


if __name__ == "__main__":
    main()
