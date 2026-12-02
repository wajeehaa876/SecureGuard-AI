
import tkinter as tk
from tkinter import scrolledtext, filedialog, messagebox
import sys
from pathlib import Path
import re
import json
import io
from contextlib import redirect_stdout
from datetime import datetime

import main as system_monitor
import file_scanner as file_monitor

# -------------------- MAIN WINDOW --------------------
root = tk.Tk()
root.title("SecureGuard AI")
root.geometry("950x750")
root.minsize(700, 550)
root.configure(bg="#101827")

# -------------------- SCROLL SYSTEM --------------------
main_canvas = tk.Canvas(root, bg="#101827", highlightthickness=0)
scrollbar = tk.Scrollbar(root, orient="vertical", command=main_canvas.yview)

main_canvas.configure(yscrollcommand=scrollbar.set)

scrollbar.pack(side="right", fill="y")
main_canvas.pack(side="left", fill="both", expand=True)

main_frame = tk.Frame(main_canvas, bg="#101827")

frame_window = main_canvas.create_window(
    (0, 0),
    window=main_frame,
    anchor="nw"
)


def update_scroll_region(event=None):
    main_canvas.configure(scrollregion=main_canvas.bbox("all"))
    main_canvas.itemconfigure(
        frame_window,
        width=main_canvas.winfo_width()
    )


main_frame.bind("<Configure>", update_scroll_region)
main_canvas.bind("<Configure>", update_scroll_region)


def on_mousewheel(event):
    main_canvas.yview_scroll(
        int(-1 * (event.delta / 120)),
        "units"
    )


main_canvas.bind_all("<MouseWheel>", on_mousewheel)

# -------------------- PATHS --------------------
if getattr(sys, "frozen", False):
    base_dir = Path(sys.executable).resolve().parent
else:
    base_dir = Path(__file__).resolve().parent

system_history_file = base_dir / "scan_history.json"
file_history_file = base_dir / "file_scan_history.json"

latest_system_report = "No system scan has been run yet."
latest_file_report = "No folder scan has been run yet."

# -------------------- HISTORY FUNCTIONS --------------------
def read_history(path):
    try:
        if path.exists():
            with open(path, "r", encoding="utf-8") as file:
                data = json.load(file)

            return data if isinstance(data, list) else []

    except (OSError, json.JSONDecodeError):
        return []

    return []


def save_history(path, records):
    try:
        with open(path, "w", encoding="utf-8") as file:
            json.dump(
                records,
                file,
                indent=4,
                ensure_ascii=False
            )

        return True

    except OSError:
        return False


# -------------------- HEADER --------------------
header = tk.Frame(main_frame, bg="#101827")
header.pack(fill="x", padx=20, pady=(20, 8))

tk.Label(
    header,
    text="SECUREGUARD AI",
    font=("Arial", 26, "bold"),
    fg="#00D4FF",
    bg="#101827"
).pack()

tk.Label(
    header,
    text="Personal Computer Security Monitor",
    font=("Arial", 12),
    fg="#D5DEE9",
    bg="#101827"
).pack(pady=(4, 10))

# -------------------- STATUS CARDS --------------------
summary_frame = tk.Frame(main_frame, bg="#101827")
summary_frame.pack(fill="x", padx=20, pady=10)


def create_stat_card(parent, title, initial_value):

    card = tk.Frame(
        parent,
        bg="#1B2638",
        padx=12,
        pady=12,
        highlightbackground="#34445B",
        highlightthickness=1
    )

    tk.Label(
        card,
        text=title,
        fg="#9FB4C9",
        bg="#1B2638",
        font=("Arial", 10, "bold")
    ).pack()

    value_label = tk.Label(
        card,
        text=initial_value,
        fg="#00D4FF",
        bg="#1B2638",
        font=("Arial", 15, "bold")
    )

    value_label.pack(pady=(8, 0))

    return card, value_label


ram_card, ram_value = create_stat_card(
    summary_frame, "RAM USAGE", "--"
)

cpu_card, cpu_value = create_stat_card(
    summary_frame, "CPU USAGE", "--"
)

risk_card, risk_value = create_stat_card(
    summary_frame, "RISK STATUS", "UNKNOWN"
)

for card in (ram_card, cpu_card, risk_card):
    card.pack(side="left", expand=True, fill="both", padx=6)


# -------------------- SECURITY ALERTS --------------------
alerts_frame = tk.LabelFrame(
    main_frame,
    text=" SECURITY ALERTS ",
    fg="#00D4FF",
    bg="#101827",
    font=("Arial", 11, "bold"),
    padx=10,
    pady=8
)

alerts_frame.pack(fill="x", padx=20, pady=10)

alerts_box = scrolledtext.ScrolledText(
    alerts_frame,
    height=8,
    wrap="word",
    bg="#0B1220",
    fg="#D5DEE9",
    font=("Consolas", 10),
    insertbackground="white"
)

alerts_box.pack(fill="both", expand=True)

alerts_box.tag_configure(
    "success",
    foreground="#36D399"
)

alerts_box.tag_configure(
    "warning",
    foreground="#FFB454"
)

alerts_box.tag_configure(
    "danger",
    foreground="#FF6B6B"
)

alerts_box.tag_configure(
    "heading",
    foreground="#00D4FF",
    font=("Consolas", 10, "bold")
)

alerts_box.insert(
    "1.0",
    "Run a system scan to view security alerts here."
)

alerts_box.configure(state="disabled")


def set_alerts(text):

    alerts_box.configure(state="normal")
    alerts_box.delete("1.0", "end")

    if not text.strip():
        text = "No alert information was returned by the scan."

    for line in text.splitlines():

        if "NO ALERTS DETECTED" in line:
            tag = "success"

        elif "HIGH RAM" in line or "HIGH CPU" in line:
            tag = "danger"

        elif (
            "REVIEW REQUIRED" in line
            or "WARNING" in line
            or "SUSPICIOUS" in line
            or "Process:" in line
            or "Location:" in line
            or "PID:" in line
        ):
            tag = "warning"

        elif "SECURITY" in line or "===" in line:
            tag = "heading"

        else:
            tag = None

        alerts_box.insert(
            "end",
            line + "\n",
            tag
        )

    alerts_box.configure(state="disabled")


# -------------------- SYSTEM SCAN --------------------
def run_scan():

    global latest_system_report

    try:

        buffer = io.StringIO()

        with redirect_stdout(buffer):
            system_monitor.system_security_check()

        output = buffer.getvalue()

        latest_system_report = output.strip() or (
            "System scan completed, but no text output was returned."
        )

        # RAM
        ram_match = re.search(
            r"RAM Usage:\s*([\d.]+)%",
            output,
            re.IGNORECASE
        )

        # CPU
        cpu_match = re.search(
            r"CPU Usage:\s*([\d.]+)%",
            output,
            re.IGNORECASE
        )

        # RISK
        risk_match = re.search(
            r"System Risk Level:\s*([^\r\n]+)",
            output,
            re.IGNORECASE
        )

        if not risk_match:
            risk_match = re.search(
                r"Risk Status\s*(?:is|:)\s*([^\r\n]+)",
                output,
                re.IGNORECASE
            )

        risk_text = (
            risk_match.group(1).strip().upper()
            if risk_match else "UNKNOWN"
        )

        ram_value.config(
            text=f"{ram_match.group(1)}%"
            if ram_match else "N/A"
        )

        cpu_value.config(
            text=f"{cpu_match.group(1)}%"
            if cpu_match else "N/A"
        )

        risk_value.config(text=risk_text)

        # RISK CARD COLOR
        if risk_text == "LOW":
            risk_value.config(fg="#36D399")
        elif risk_text in ("REVIEW REQUIRED", "HIGH"):
            risk_value.config(fg="#FF6B6B")
        else:
            risk_value.config(fg="#FFB454")

        
        # -------------------- IMPROVED ALERTS --------------------
        alert_lines = []

        in_alert_section = False
        in_suspicious_section = False

        for line in output.splitlines():

            clean_line = line.strip()
            section_name = clean_line.upper()

            if section_name == "[ SECURITY ALERTS ]":
                in_alert_section = True
                in_suspicious_section = False
                continue

            if section_name == "[ SECURITY REPORT ]":
                in_alert_section = False

            if section_name == "[ SUSPICIOUS PROCESS DETECTION ]":
                in_suspicious_section = True
                in_alert_section = False
                continue

            if section_name == "[ SECURITY RISK SUMMARY ]":
                in_suspicious_section = False

            # Only collect actual warnings from SECURITY ALERTS
            if in_alert_section and clean_line.upper().startswith("WARNING:"):
                alert_lines.append(clean_line)

            # Collect suspicious process details only from
            # the suspicious process detection section
            elif in_suspicious_section:

                if clean_line.lower() == "review required!":
                    alert_lines.append(clean_line)

                elif re.match(
                    r"^(Process:|PID:|Location:)",
                    clean_line,
                    re.IGNORECASE
                ):
                    alert_lines.append(clean_line)

        # BUILD ALERT MESSAGE
        if alert_lines:

            alert_message = (
                "SECURITY WARNINGS / REVIEW REQUIRED\n"
                + "=" * 40
                + "\n"
                + "\n".join(alert_lines)
                + "\n\nPlease review the reported items."
            )

        else:

            alert_message = (
                "NO ALERTS DETECTED BY CURRENT CHECKS\n"
                "\nNo high RAM or CPU warnings were reported."
                "\nNo high-memory process warnings were reported."
                "\nNo unusual process locations were reported."
                "\n\nNote: This does not guarantee that the computer is malware-free."
            )

        set_alerts(alert_message)


        # -------------------- SAVE SYSTEM HISTORY --------------------
        records = read_history(system_history_file)

        records.insert(0, {
            "date": datetime.now().strftime(
                "%Y-%m-%d %H:%M:%S"
            ),
            "report": latest_system_report
        })

        save_history(system_history_file, records[:100])

        messagebox.showinfo(
            "Scan Complete",
            "System scan finished. Check the dashboard and alerts section."
        )

   

    except Exception as error:

        messagebox.showerror(
            "Scan Error",
            f"Could not complete system scan.\n\n{error}"
        )


# -------------------- VIEW SYSTEM SCAN HISTORY --------------------
def show_history():

    history_window = tk.Toplevel(root)
    history_window.title("System Scan History")
    history_window.geometry("700x450")
    history_window.configure(bg="#101827")

    tk.Label(
        history_window,
        text="SYSTEM SECURITY SCAN HISTORY",
        font=("Arial", 17, "bold"),
        fg="#00D4FF",
        bg="#101827"
    ).pack(pady=12)

    history_text = scrolledtext.ScrolledText(
        history_window,
        wrap="word",
        bg="#0B1220",
        fg="#D5DEE9",
        font=("Consolas", 10)
    )

    history_text.pack(fill="both", expand=True, padx=12, pady=12)

    records = read_history(system_history_file)

    if not records:

        history_text.insert(
            "end",
            "No system scan history available yet."
        )

    else:

        for index, record in enumerate(records, 1):

            history_text.insert(
                "end",
                f"SCAN #{index}\n"
                f"Date: {record.get('date', 'Unknown')}\n"
            )

            history_text.insert(
                "end",
                record.get("report", "No report saved.") + "\n"
            )

            history_text.insert(
                "end",
                "-" * 60 + "\n\n"
            )

    history_text.configure(state="disabled")


# -------------------- FILE SCANNER FUNCTION --------------------
def browse_and_scan_folder():

    global latest_file_report

    folder_path = filedialog.askdirectory(
        title="Select Folder to Scan"
    )

    if not folder_path:
        return

   

    try:

        buffer = io.StringIO()

        with redirect_stdout(buffer):
            file_monitor.scan_folder(folder_path)

        output = buffer.getvalue()

        latest_file_report = output.strip() or (
            "Folder scan completed, but no text output was returned."
        )

        # FILE COUNTS
        scanned_match = re.search(
            r"Files scanned:\s*(\d+)",
            output,
            re.IGNORECASE
        )

        threat_match = re.search(
            r"Known threats detected:\s*(\d+)",
            output,
            re.IGNORECASE
        )

        review_match = re.search(
            r"Files requiring review:\s*(\d+)",
            output,
            re.IGNORECASE
        )

        scanned = int(scanned_match.group(1)) if scanned_match else 0
        threats = int(threat_match.group(1)) if threat_match else 0
        review = int(review_match.group(1)) if review_match else 0

        # SAVE FILE SCAN HISTORY
        records = read_history(file_history_file)

        records.insert(0, {
            "date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "folder": folder_path,
            "files_scanned": scanned,
            "known_threats": threats,
            "files_requiring_review": review,
            "report": latest_file_report
        })

        save_history(file_history_file, records[:100])

        # RESULTS WINDOW
        result_window = tk.Toplevel(root)
        result_window.title("Folder Scan Results")
        result_window.geometry("750x500")
        result_window.configure(bg="#101827")

        tk.Label(
            result_window,
            text="FOLDER SECURITY SCAN RESULTS",
            font=("Arial", 17, "bold"),
            fg="#00D4FF",
            bg="#101827"
        ).pack(pady=12)

        result_box = scrolledtext.ScrolledText(
            result_window,
            wrap="word",
            bg="#0B1220",
            fg="#D5DEE9",
            font=("Consolas", 10)
        )

        result_box.pack(
            fill="both",
            expand=True,
            padx=12,
            pady=12
        )

        result_box.insert("1.0", latest_file_report)
        result_box.configure(state="disabled")

    

    except Exception as error:

        messagebox.showerror(
            "Folder Scan Error",
            f"Could not scan selected folder.\n\n{error}"
        )


# -------------------- VIEW FILE SCAN HISTORY --------------------
def show_file_scan_history():

    history_window = tk.Toplevel(root)
    history_window.title("File Scan History")
    history_window.geometry("750x500")
    history_window.configure(bg="#101827")

    tk.Label(
        history_window,
        text="FILE SCAN HISTORY",
        font=("Arial", 17, "bold"),
        fg="#00D4FF",
        bg="#101827"
    ).pack(pady=12)

    history_text = scrolledtext.ScrolledText(
        history_window,
        wrap="word",
        bg="#0B1220",
        fg="#D5DEE9",
        font=("Consolas", 10)
    )

    history_text.pack(fill="both", expand=True, padx=12, pady=12)

    records = read_history(file_history_file)

    if not records:

        history_text.insert(
            "end",
            "No file scan history available yet."
        )

    else:

        for index, record in enumerate(records, 1):

            history_text.insert(
                "end",
                f"FILE SCAN #{index}\n"
            )

            history_text.insert(
                "end",
                f"Date: {record.get('date', 'Unknown')}\n"
            )

            history_text.insert(
                "end",
                f"Folder: {record.get('folder', 'Unknown')}\n"
            )

            history_text.insert(
                "end",
                f"Files scanned: {record.get('files_scanned', 0)}\n"
            )

            history_text.insert(
                "end",
                f"Known threats detected: {record.get('known_threats', 0)}\n"
            )

            history_text.insert(
                "end",
                f"Files requiring review: {record.get('files_requiring_review', 0)}\n"
            )

            if record.get("report"):

                history_text.insert(
                    "end",
                    "Full scan report:\n"
                    + record.get("report")
                    + "\n"
                )

            history_text.insert(
                "end",
                "-" * 60 + "\n\n"
            )

    history_text.configure(state="disabled")


# -------------------- EXPORT SYSTEM REPORT --------------------
def export_system_report():

    report = latest_system_report

    if not report or report == "No system scan has been run yet.":

        records = read_history(system_history_file)

        if records:
            report = records[0].get("report", "No report saved.")

        else:

            messagebox.showinfo(
                "No Report",
                "Please run a system scan first."
            )
            return

    destination = filedialog.asksaveasfilename(
        title="Export System Scan Report",
        defaultextension=".txt",
        filetypes=[("Text file", "*.txt")],
        initialfile="SecureGuard_System_Report.txt"
    )

    if not destination:
        return

    try:

        with open(destination, "w", encoding="utf-8") as file:

            file.write("SECUREGUARD AI - SYSTEM SCAN REPORT\n")

            file.write(
                "Generated: "
                + datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                + "\n\n"
            )

            file.write(report)

        messagebox.showinfo(
            "Export Complete",
            "System report saved successfully."
        )

    except OSError as error:

        messagebox.showerror(
            "Export Error",
            f"Could not save report.\n\n{error}"
        )


# -------------------- EXPORT FILE SCAN REPORT --------------------
def export_file_scan_report():

    records = read_history(file_history_file)

    if not records:

        messagebox.showinfo(
            "No Report",
            "Please scan a folder first."
        )
        return

    destination = filedialog.asksaveasfilename(
        title="Export File Scan Report",
        defaultextension=".txt",
        filetypes=[("Text file", "*.txt")],
        initialfile="SecureGuard_File_Scan_Report.txt"
    )

    if not destination:
        return

    try:

        with open(destination, "w", encoding="utf-8") as file:

            file.write("SECUREGUARD AI - FILE SCAN HISTORY REPORT\n")

            file.write(
                "Exported: "
                + datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                + "\n\n"
            )

            for index, record in enumerate(records, 1):

                file.write(f"FILE SCAN #{index}\n")

                file.write(
                    f"Date: {record.get('date', 'Unknown')}\n"
                )

                file.write(
                    f"Folder: {record.get('folder', 'Unknown')}\n"
                )

                file.write(
                    f"Files scanned: {record.get('files_scanned', 0)}\n"
                )

                file.write(
                    f"Known threats detected: {record.get('known_threats', 0)}\n"
                )

                file.write(
                    f"Files requiring review: {record.get('files_requiring_review', 0)}\n"
                )

                file.write(
                    record.get("report", "") + "\n"
                )

                file.write("-" * 60 + "\n\n")

        messagebox.showinfo(
            "Export Complete",
            "File scan report saved successfully."
        )

    except OSError as error:

        messagebox.showerror(
            "Export Error",
            f"Could not save report.\n\n{error}"
        )


# -------------------- BUTTONS --------------------
button_frame = tk.Frame(main_frame, bg="#101827")
button_frame.pack(fill="x", padx=20, pady=10)


def make_button(parent, text, command):

    return tk.Button(
        parent,
        text=text,
        command=command,
        bg="#183A56",
        fg="white",
        activebackground="#245A7E",
        activeforeground="white",
        font=("Arial", 11, "bold"),
        relief="flat",
        padx=10,
        pady=10,
        cursor="hand2"
    )


make_button(
    button_frame,
    "RUN SECURITY SCAN",
    run_scan
).pack(fill="x", pady=5)

make_button(
    button_frame,
    "VIEW SCAN HISTORY",
    show_history
).pack(fill="x", pady=5)

make_button(
    button_frame,
    "BROWSE & SCAN FOLDER",
    browse_and_scan_folder
).pack(fill="x", pady=5)

make_button(
    button_frame,
    "VIEW FILE SCAN HISTORY",
    show_file_scan_history
).pack(fill="x", pady=5)

make_button(
    button_frame,
    "EXPORT SYSTEM REPORT",
    export_system_report
).pack(fill="x", pady=5)

make_button(
    button_frame,
    "EXPORT FILE SCAN REPORT",
    export_file_scan_report
).pack(fill="x", pady=5)


# -------------------- FOOTER --------------------
footer = tk.Label(
    main_frame,
    text=(
        "SecureGuard AI | Read-only monitoring | "
        "No files are deleted or modified"
    ),
    fg="#8396AA",
    bg="#101827",
    font=("Arial", 9)
)

footer.pack(pady=(10, 20))


# -------------------- START APPLICATION --------------------
root.mainloop()
