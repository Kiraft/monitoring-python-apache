import re
import csv

# Ruta del log de Apache
log_file = "../logs/access.log"
output_file = "../reportes/apache_seguridad.csv"

# Patrón para el formato de log combinado
log_pattern = re.compile(
    r'(?P<ip>\S+) \S+ \S+ \[(?P<datetime>.+?)\] "(?P<request>.+?)" (?P<status>\d{3}) (?P<size>\S+)'
)

# Códigos HTTP considerados sospechosos
security_status_codes = {"401", "403", "404"}

# Palabras clave sospechosas en la URL
suspicious_keywords = [
    "admin", "login", "phpmyadmin", "wp-login", "config", "cmd", "eval", "select", "union"
]

# Abrir el archivo de log y el de salida
with open(log_file, "r") as infile, open(output_file, "w", newline="") as outfile:
    writer = csv.writer(outfile)
    writer.writerow(["Fecha y Hora", "IP", "Método", "Ruta", "Código", "Detalle"])

    for line in infile:
        match = log_pattern.search(line)
        if match:
            ip = match.group("ip")
            datetime = match.group("datetime")
            request = match.group("request")
            status = match.group("status")
            size = match.group("size")

            try:
                method, path, *_ = request.split()
            except ValueError:
                # Por si la línea está incompleta o no sigue el formato
                continue

            if (
                status in security_status_codes
                or any(keyword in path.lower() for keyword in suspicious_keywords)
            ):
                detalle = line.strip()
                writer.writerow([datetime, ip, method, path, status, detalle])
