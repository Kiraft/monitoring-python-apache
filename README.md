# Sistema de Monitoreo de Seguridad para Apache HTTP Server

Sistema completo de análisis y monitoreo en tiempo real de logs de Apache para detectar actividad sospechosa, intentos de intrusión y vulnerabilidades.

## 📋 Descripción

Este proyecto proporciona dos herramientas complementarias para analizar logs de Apache:
- **Análisis estático** de logs históricos
- **Monitoreo en tiempo real** con detección de intrusos

## 🚀 Características

### Detección de Amenazas
- ✅ Códigos HTTP sospechosos (401, 403, 404, 500, 502, 503, 400)
- ✅ URLs con palabras clave peligrosas (admin, phpmyadmin, wp-login, cmd, eval, select, union)
- ✅ Métodos HTTP no seguros (PUT, DELETE, CONNECT, TRACE)
- ✅ Errores críticos del servidor
- ✅ **Detección de intrusos**: Alerta cuando una IP genera 3+ eventos en menos de 2 minutos

### Reportes
- 📊 Exportación a CSV para análisis posterior
- 📝 Reportes formateados en tiempo real
- 🚨 Alertas inmediatas en consola

## 📦 Requisitos

- Python 3.6+
- Acceso de lectura a los logs de Apache:
  - `/var/log/apache2/access.log`
  - `/var/log/apache2/error.log`

## 🛠️ Instalación

```bash
# Clonar o descargar el proyecto
cd apache2

# No requiere dependencias externas, solo Python estándar
```

## 📖 Uso

### 1. Script de Análisis Estático (`script_sec.py`)

Analiza logs existentes y genera un reporte CSV.

```bash
cd scripts
python script_sec.py
```

**Qué hace:**
- Lee el archivo `access.log` completo
- Extrae todos los eventos de seguridad
- Genera `apache_seguridad.csv` con los resultados

**Cuándo usarlo:**
- Para análisis post-mortem
- Para revisar qué sucedió en el pasado
- Para generar reportes históricos

**Salida:** `reportes/apache_seguridad.csv`
```csv
Fecha y Hora,IP,Método,Ruta,Código,Detalle
19/May/2025:22:33:37 -0600,127.0.0.1,GET,/admin,404,...
```

### 2. Script de Monitoreo en Tiempo Real (`monitoreo.py`)

Monitorea logs continuamente y detecta amenazas en tiempo real.

```bash
cd scripts
python monitoreo.py
```

**Qué hace:**
- Monitorea `access.log` y `error.log` simultáneamente
- Detecta actividad sospechosa en tiempo real
- Identifica IPs con comportamiento de intruso
- Genera reportes cada 20 segundos
- Emite alertas inmediatas en consola

**Cuándo usarlo:**
- Para vigilancia activa del servidor
- Para detectar ataques en curso
- Para respuesta inmediata a incidentes

**Salida:** `reportes/reporte_seguridad.txt`
```
Fuente      Fecha y Hora          IP              Método  Ruta                          Código / Mensaje
--------------------------------------------------------------------------------------------------------------------------------
access.log  20/May/2025:18:49:09  127.0.0.1       GET     /admin                        404
```

**Ejemplo de alerta:**
```
🚨 INTRUSO DETECTADO: IP sospechosa 192.168.1.100 con 5 eventos en menos de 2 minutos.
```

**Detener el monitoreo:** Presiona `Ctrl+C`

## 🔍 Patrones de Detección

### Códigos HTTP Sospechosos
- `400` - Bad Request
- `401` - No autorizado
- `403` - Prohibido
- `404` - No encontrado (posible escaneo)
- `500`, `502`, `503` - Errores del servidor

### Palabras Clave en URLs
- `admin`, `login` - Intentos de acceso a paneles administrativos
- `phpmyadmin`, `wp-login` - Ataques a aplicaciones comunes
- `config` - Búsqueda de archivos de configuración
- `cmd`, `eval` - Intentos de ejecución de código
- `select`, `union` - Posible inyección SQL

### Métodos HTTP Peligrosos
- `PUT`, `DELETE` - Modificación/eliminación de recursos
- `CONNECT`, `TRACE` - Métodos usados en ataques

### Errores Críticos (error.log)
- Permisos denegados
- Scripts fallidos
- Errores de configuración

## 📁 Estructura de Archivos

```
apache2/
├── scripts/                  # Scripts de análisis
│   ├── monitoreo.py         # Monitoreo en tiempo real
│   └── script_sec.py        # Análisis estático
├── logs/                     # Logs de Apache
│   ├── access.log           # Log de accesos
│   ├── error.log            # Log de errores
│   └── other_vhosts_access.log
├── reportes/                 # Reportes generados
│   ├── reporte_seguridad.txt    # Generado por monitoreo.py
│   └── apache_seguridad.csv     # Generado por script_sec.py
└── README.md                 # Este archivo
```

## ⚙️ Configuración

Si tus logs de Apache están en una ubicación diferente, edita las rutas en los scripts:

**En `scripts/script_sec.py`:**
```python
log_file = "../logs/access.log"  # Cambiar ruta aquí
```

**En `scripts/monitoreo.py`:**
```python
access_log = "../logs/access.log"  # Cambiar ruta aquí
error_log = "../logs/error.log"    # Cambiar ruta aquí
```

**Nota:** Las rutas son relativas a la carpeta `scripts/`. Si usas logs del sistema (ej. `/var/log/apache2/`), actualiza las rutas en los scripts.

## 🔐 Permisos

Asegúrate de tener permisos de lectura en los archivos de log:

```bash
# Si es necesario, ejecutar con sudo
cd scripts
sudo python monitoreo.py
```

## 💡 Casos de Uso

1. **Detección de Escaneo de Vulnerabilidades**
   - Múltiples 404 en rutas administrativas
   - Intentos de acceso a phpmyadmin, wp-login

2. **Intentos de Intrusión**
   - Múltiples eventos desde la misma IP
   - Ataques de fuerza bruta (múltiples 401)

3. **Inyección SQL**
   - URLs con keywords: `select`, `union`, `or 1=1`

4. **Ataques DoS/DDoS**
   - Gran cantidad de errores 500/502/503
   - Alta frecuencia de requests desde pocas IPs

## 📊 Análisis de Resultados

### Con Excel/LibreOffice
Abre `apache_seguridad.csv` para análisis con filtros y gráficos.

### Con Python/Pandas
```python
import pandas as pd
df = pd.read_csv('reportes/apache_seguridad.csv')
print(df.groupby('IP').size().sort_values(ascending=False))
```

## 🤝 Contribuciones

Mejoras sugeridas:
- Integración con sistemas de alertas (email, Slack)
- Dashboard web en tiempo real
- Bloqueo automático de IPs sospechosas vía iptables
- Machine Learning para detección de patrones anómalos

## 📝 Licencia

Proyecto de código abierto para uso educativo y profesional.

## ⚠️ Notas

- El monitoreo en tiempo real consume recursos mínimos (sleep de 1s entre lecturas)
- Los reportes se actualizan cada 20 segundos para evitar I/O excesivo
- Las IPs se alertan solo una vez para evitar spam de notificaciones
