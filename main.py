
import psutil
import platform


def system_security_check():
    print("=" * 45)
    print("       SECUREGUARD AI")
    print("       SYSTEM SECURITY CHECK")
    print("=" * 45)

    alerts = []

    # SYSTEM INFORMATION
    print("\n[ SYSTEM INFORMATION ]")
    print("Operating System:", platform.system())
    print("Computer Name:", platform.node())

    # RAM MONITOR
    print("\n[ RAM MONITOR ]")
    ram = psutil.virtual_memory()
    print(f"RAM Usage: {ram.percent}%")
    print(f"Available RAM: {ram.available / (1024**3):.2f} GB")

    if ram.percent >= 85:
        alerts.append("HIGH RAM USAGE detected!")

    # CPU MONITOR
    print("\n[ CPU MONITOR ]")
    cpu = psutil.cpu_percent(interval=1)
    print(f"CPU Usage: {cpu}%")

    if cpu >= 80:
        alerts.append("HIGH CPU USAGE detected!")
       

    # PROCESS MONITOR
    print("\n[ RUNNING PROCESSES ]")
    processes = []

    for process in psutil.process_iter(
        ["pid", "name", "memory_percent"]
    ):
        try:
            processes.append(process.info)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    processes.sort(
        key=lambda p: p.get("memory_percent") or 0,
        reverse=True
    )

    for process in processes[:10]:
        memory = process.get("memory_percent") or 0

        print(
            f"PID: {process['pid']} | "
            f"Name: {process['name']} | "
            f"RAM: {memory:.2f}%"
        )

        if memory >= 20:
            alerts.append(
                f"High memory process for review: {process['name']}"
            )

    # NETWORK MONITOR
    print("\n[ NETWORK MONITOR - LISTENING PORTS ]")

    try:
        connections = psutil.net_connections(kind="inet")
        listening_ports = []

        for connection in connections:
            if connection.status == psutil.CONN_LISTEN:
                port = connection.laddr.port
                address = connection.laddr.ip
                pid = connection.pid

                try:
                    process_name = (
                        psutil.Process(pid).name() if pid else "Unknown"
                    )
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    process_name = "Unknown"

                listening_ports.append(
                    (port, address, pid, process_name)
                )

        listening_ports.sort(key=lambda item: item[0])

        if listening_ports:
            for port, address, pid, name in listening_ports:
                print(
                    f"Port: {port} | Address: {address} | "
                    f"PID: {pid} | Process: {name}"
                )
        else:
            print("No listening ports were found.")

    except psutil.AccessDenied:
        print("Permission denied while reading network information.")

    except OSError as error:
        print("Network information unavailable:", error)
    # ACTIVE NETWORK CONNECTIONS
    print("\n[ ACTIVE NETWORK CONNECTIONS ]")

    try:
        connections = psutil.net_connections(kind="inet")
        active_connections = []

        for connection in connections:
            if connection.status == psutil.CONN_ESTABLISHED:
                remote = connection.raddr
                local = connection.laddr
                pid = connection.pid

                try:
                    process_name = (
                        psutil.Process(pid).name() if pid else "Unknown"
                    )
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    process_name = "Unknown"

                active_connections.append(
                    (process_name, local, remote, pid)
                )

        if active_connections:
            for name, local, remote, pid in active_connections:
                print(
                    f"Process: {name} | "
                    f"Local: {local} | "
                    f"Remote: {remote} | "
                    f"PID: {pid}"
                )
        else:
            print("No established connections found.")

    except psutil.AccessDenied:
        print("Permission denied while reading connections.")

    except OSError as error:
        print("Connection information unavailable:", error)
       # SUSPICIOUS PROCESS DETECTION
    print("\n[ SUSPICIOUS PROCESS DETECTION ]")

    suspicious_processes = []

    for process in psutil.process_iter(
        ["pid", "name", "exe"]
    ):
        try:
            process_info = process.info
            process_name = process_info["name"]
            process_path = process_info["exe"]

            if not process_path:
                continue

            process_path = process_path.lower()

            if (
                "\\temp\\" in process_path
                or "\\downloads\\" in process_path
            ):
                suspicious_processes.append(
                    (process_name, process.info["pid"], process_path)
                )

        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    if suspicious_processes:
        for name, pid, path in suspicious_processes:
            print("Review Required!")
            print("Process:", name)
            print("PID:", pid)
            print("Location:", path)
            print("-" * 40)
    else:
        print("No unusual process locations detected.")
    # SECURITY RISK SUMMARY
    print("\n[ SECURITY RISK SUMMARY ]")

    risk_level = "LOW"
    risk_reasons = []
    if ram.percent >= 85:
        risk_reasons.append("High RAM usage")

    if cpu >= 80:
        risk_reasons.append("High CPU usage")

    if suspicious_processes:
        risk_reasons.append("Processes found in unusual locations")

    if risk_reasons:
        risk_level = "REVIEW REQUIRED"

    print("System Risk Level:", risk_level)

    if risk_reasons:
        print("Reasons for review:")
        for reason in risk_reasons:
            print("-", reason)
    else:
        print("No issues detected by current checks.")
    # SECURITY ALERTS
    print("\n[ SECURITY ALERTS ]")

    if alerts:
        for alert in alerts:
            print("WARNING:", alert)
    else:
        print("No high resource usage alerts.")

    # SECURITY REPORT
    print("\n[ SECURITY REPORT ]")
    print("System monitoring completed.")
    print("Network ports are listed for review only.")
    print("An open port does not automatically mean a threat.")
    print("No files, processes, or network settings were modified.")
    print("=" * 45)


if __name__ == "__main__":
    system_security_check()