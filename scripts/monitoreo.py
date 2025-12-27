import re
import time
from datetime import datetime, timedelta
import os

# Archivos de log
access_log = "../logs/access.log"
error_log = "../logs/error.log"
output_file = "../reportes/reporte_seguridad.txt"

# Regex para access.log
access_pattern = re.compile(
    r'(?P<ip>\S+) \S+ \S+ \[(?P<datetime>[^\]]+)\] "(?P<request>[^"]*)" (?P<status>\d{3}) (?P<size>\S+)'
)

# Regex para error.log
error_pattern = re.compile(
    r'\[(?P<datetime>[^\]]+)\] \[.*?:(?P<level>\w+)\] \[pid \d+:tid \d+\](?: \[client (?P<ip>\d+\.\d+\.\d+\.\d+)\])? (?P<message>.*)'
)

suspect_status = {"401", "403", "404", "500", "502", "503", "400"}
suspicious_keywords = ["admin", "login", "phpmyadmin", "wp-login", "config", "cmd", "eval", "select", "union"]
suspicious_methods = {"PUT", "DELETE", "CONNECT", "TRACE"}

# Datos en memoria
ip_eventos = {}              # Eventos por IP
ips_alertadas = set()        # Para evitar repetir alertas
eventos_guardados = set()    # Para no duplicar eventos
eventos_temporales = []      # Para escribir en el archivo cada 20s

def parse_datetime(date_str):
    try:
        return datetime.strptime(date_str.split()[0], "%d/%b/%Y:%H:%M:%S")
    except:
        try:
            return datetime.strptime(date_str, "%a %b %d %H:%M:%S.%f %Y")
        except:
            return datetime.strptime(date_str, "%a %b %d %H:%M:%S %Y")

def registrar_evento(fuente, datetime_str, ip, metodo, ruta, detalle):
    clave = (fuente, datetime_str, ip, metodo, ruta, detalle)
    if clave in eventos_guardados:
        return
    eventos_guardados.add(clave)
    eventos_temporales.append(clave)

    # Verificar IP sospechosa
    fecha = parse_datetime(datetime_str)
    ip_eventos.setdefault(ip, []).append(fecha)
    recientes = [t for t in ip_eventos[ip] if fecha - t <= timedelta(minutes=2)]
    ip_eventos[ip] = recientes
    if len(recientes) >= 3 and ip not in ips_alertadas:
        print(f"🚨 INTRUSO DETECTADO: IP sospechosa {ip} con {len(recientes)} eventos en menos de 2 minutos.")
        ips_alertadas.add(ip)

# Inicializar archivo de salida
def inicializar_archivo():
    with open(output_file, "w") as out:
        headers = ["Fuente", "Fecha y Hora", "IP", "Método", "Ruta", "Código / Mensaje"]
        sizes = [12, 22, 16, 8, 30, 40]
        out.write("".join(h.ljust(s) for h, s in zip(headers, sizes)) + "\n")
        out.write("-" * sum(sizes) + "\n")

def volcar_eventos():
    if eventos_temporales:
        with open(output_file, "a") as out:
            sizes = [12, 22, 16, 8, 30, 40]
            for e in eventos_temporales:
                out.write("".join(str(x)[:s].ljust(s) for x, s in zip(e, sizes)) + "\n")
        print(f"📝 Archivo actualizado con {len(eventos_temporales)} eventos.")
        eventos_temporales.clear()

inicializar_archivo()

# Posicionar punteros al final
with open(access_log, "r") as a, open(error_log, "r") as e:
    a.seek(0, os.SEEK_END)
    e.seek(0, os.SEEK_END)

    print("👀 Monitoreando logs en tiempo real...\nPresiona Ctrl+C para detener.\n")
    try:
        last_write = time.time()
        while True:
            now = time.time()

            # Leer access.log
            line = a.readline()
            if line:
                match = access_pattern.search(line)
                if match:
                    ip = match.group("ip")
                    datetime_str = match.group("datetime")
                    request = match.group("request")
                    status = match.group("status")

                    try:
                        method, path, *_ = request.split()
                    except ValueError:
                        continue

                    if (
                        status in suspect_status
                        or any(k in path.lower() for k in suspicious_keywords)
                        or method.upper() in suspicious_methods
                    ):
                        registrar_evento("access.log", datetime_str, ip, method, path, status)

            # Leer error.log
            line = e.readline()
            if line:
                match = error_pattern.search(line)
                if match:
                    datetime_str = match.group("datetime")
                    level = match.group("level")
                    ip = match.group("ip") or "-"
                    message = match.group("message")

                    if any(w in message.lower() for w in ["denied", "permission", "not found", "failed", "script", "error"]):
                        registrar_evento("error.log", datetime_str, ip, "-", "-", level.upper() + ": " + message.strip())

            # Actualizar cada 20 segundos
            if now - last_write >= 20:
                volcar_eventos()
                last_write = now

            time.sleep(1)

    except KeyboardInterrupt:
        print("\n🛑 Monitoreo detenido por el usuario.")
        volcar_eventos()
