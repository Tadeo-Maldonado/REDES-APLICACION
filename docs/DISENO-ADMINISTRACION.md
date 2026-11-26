# NetOrch 2.0 — Administración masiva de switches con red de seguridad

Documento de diseño. Estado: **aprobado en lo general — fase F0 en curso**.
Fecha: 2026-11-26.

> **Regla número uno: primero visibilidad, luego administración.** La administración es un
> módulo **añadido y separado**. La visibilidad actual (recolección, mapeo, hallazgos, reportes,
> diagrama) no se mueve ni se reescribe, y queda protegida por pruebas de regresión que deben
> pasar antes de cualquier cambio al código.

---

## 1. Objetivo

Pasar de *ver* la red a *operarla*: aplicar el mismo cambio en muchos switches a la vez
(ej. dar de alta la VLAN 120 en 20 equipos), con validación previa, verificación posterior,
confirmación del operador y **regreso automático a la configuración original** si el switch
deja de responder.

### Alcance de la v1 (acordado)

| # | Operación | Ejemplo |
|---|---|---|
| 1 | Crear / borrar VLAN (con nombre) | `vlan 120 name USUARIOS` |
| 2 | Agregar / quitar una VLAN en trunks | VLAN 120 en los uplinks |
| 3 | Asignar VLAN de acceso a puertos | Gi1/0/5–10 → VLAN 120 |
| 4 | Descripción y shutdown / no shutdown de puertos | |

Fuera de la v1: comandos libres en masa, firmware, ACLs, routing.

### Decisiones tomadas

| Tema | Decisión |
|---|---|
| Plataformas | Las actuales + más Cisco (Catalyst 1200/1300, CBS350, SG300/350, industriales IE) |
| Reinicio como red de seguridad | **Casilla por cambio**. Marcada: se permite reinicio programado como último recurso. Sin marcar: nunca se reinicia |
| Qué es una falla | El switch **deja de responder a la app por su IP de gestión** |
| Guardar a startup (`write memory`) | **Solo con confirmación** del operador |
| Usuarios | Hoy solo Litch, pero con **usuarios, login, roles y proyectos por usuario** |
| Credenciales | Se guardan **cifradas**, nunca en texto plano |
| Red | La app usa **solo los puertos estrictamente necesarios** |
| Gestión del switch | Puede ser por SVI (VLAN) o por interfaz (puerto L3 / mgmt): ambas válidas |
| Laboratorio | 3 switches **Cisco Catalyst** físicos (ya validados en visibilidad), **con acceso por consola** |
| Auditoría | Comentario opcional por cambio + bitácora automática (sin ticket obligatorio) |
| Verificación que no cuadra | `REQUIERE_ATENCIÓN` **con el motivo** (qué se esperaba, qué hay y la salida del switch) + deshacer con un clic |
| Acceso a la app | Solo desde la laptop de Litch (`127.0.0.1`); HTTPS queda como opción futura |
| Prioridad de marcas | Ninguna: todas las plataformas por igual; cada una se habilita al pasar su matriz de laboratorio |
| Ventana de confirmación | 10 min por defecto (ajustable); si no se confirma → se revierte |
| Relación con la visibilidad | Módulo aparte; la visibilidad no cambia (ver regla número uno) |

---

## 2. Principios de diseño

1. **Nunca dejar un switch a medias.** Cada cambio es una transacción por equipo: termina
   confirmado o termina revertido. Si la app se cierra o la laptop se apaga, la red de seguridad
   del switch (temporizador) sigue actuando.
2. **Primero mostrar, después ejecutar.** Todo cambio pasa por una vista previa con los comandos
   exactos por switch y su comando inverso.
3. **La app no se corta las piernas.** Se niega a tocar la VLAN, el puerto o el trunk por donde
   ella misma gestiona el switch, salvo confirmación especial.
4. **Detectar, no suponer.** Antes de cambiar nada se detecta qué sabe hacer *ese* switch con
   *ese* firmware (rollback nativo, temporizador, etc.) y se elige el mecanismo.
5. **Poco a poco.** Un switch canario, luego lotes; si algo falla, se detiene el resto.
6. **Todo queda registrado.** Quién, cuándo, qué, el respaldo previo y el resultado.
7. **Escritura apagada por defecto.** La administración se libera por etapas (sección 10).

---

## 3. Arquitectura

```mermaid
flowchart LR
    UI["Interfaz (Streamlit)<br/>login · inventario · cambios · reportes"]
    DB[("SQLite local (WAL)<br/>usuarios · inventario · cambios<br/>respaldos · bitácora")]
    W["Motor de cambios<br/>(proceso aparte)"]
    V["Bóveda de credenciales<br/>AES-GCM + llave en el<br/>almacén seguro del SO"]
    D["Drivers por plataforma<br/>lectura · plantillas · rollback"]
    SW["Switches"]
    UI <--> DB
    W <--> DB
    W --> V
    W --> D --> SW
```

- **La interfaz no ejecuta cambios.** Solo crea el cambio en la base de datos y muestra su avance.
- **El motor de cambios es un proceso aparte** (se lanza con la app). Si se cierra el navegador,
  el cambio continúa. Si se cae el motor, al reiniciar retoma cada switch desde su último paso
  registrado y concilia con el estado real del equipo.
- **Drivers por plataforma**: cada uno sabe leer, generar los comandos de las 4 operaciones con
  su inverso, detectar sus capacidades de rollback y verificar.
- **Una sola instancia** del motor (bloqueo de archivo) para que nunca haya dos ejecutando lo mismo.

Organización del código: **la visibilidad no se mueve**. Todo lo nuevo vive en paquetes
aparte y reutiliza la visibilidad solo como librería (lectura de estado, parsers, conexión SSH):

```
netorch/                 ← visibilidad actual, sin cambios de estructura
  engine.py, parsers/, classifier.py, findings.py, report.py, topology.py, oui.py, ...
netorch/admin/           ← NUEVO
  auth/        usuarios, sesiones, roles
  vault/       credenciales cifradas
  inventory/   equipos, sitios, etiquetas, perfiles de credenciales
  drivers/     plantillas, comandos inversos, capacidades de rollback por plataforma
  changes/     modelo de cambio, plan, guardas, máquina de estados, motor
app.py                   ← la pestaña «Administración» solo aparece si se habilita
```

La pestaña de administración se activa con un interruptor de configuración (apagado por
defecto). Con el interruptor apagado, la app se ve y se comporta exactamente como hoy.

---

## 4. El objeto «Cambio»

Un **Cambio** agrupa: título, comentario, autor, operaciones, switches destino y opciones
(permitir reinicio, ventana de confirmación, tamaño de lote, canario).

### 4.1 Flujo

```mermaid
flowchart TD
    A[Borrador] --> B[Plan: comandos + inverso por switch]
    B --> C[Pre-checks]
    C -->|bloqueos| X[No ejecutable: se explica por qué]
    C --> D[Vista previa y aprobación]
    D --> E[Ejecución: canario → lotes]
    E --> F[Esperando confirmación]
    F -->|Confirmar| G[Desarmar temporizador + write memory]
    F -->|Sin confirmar / Revertir| H[Revertir]
```

### 4.2 Estados por switch

| Estado | Qué pasa |
|---|---|
| `PENDIENTE` | En cola |
| `PRECHECK` | Alcanzable, credenciales, capacidades, estado actual, ruta de gestión |
| `RESPALDO` | Se guarda el running-config completo en la BD (y si running ≠ startup, se avisa) |
| `ARMADO` | Se activa la red de seguridad del switch (sección 5) |
| `APLICANDO` | Se envían los comandos |
| `VERIFICANDO` | ¿Sigue respondiendo por su IP? ¿Quedó lo que se pidió? |
| `POR_CONFIRMAR` | Todo bien; temporizador sigue armado hasta que el operador confirme |
| `CONFIRMADO` | Temporizador desarmado + `write memory` |
| `REVERTIDO` | Volvió a la configuración original (se registra el mecanismo usado) |
| `REQUIERE_ATENCIÓN` | Responde, pero la verificación no cuadra. Se muestra **el motivo**: qué se esperaba, qué se encontró y la salida exacta del switch (p. ej. `% Invalid input`, VLAN reservada, puerto en modo trunk). Se ofrece *deshacer* con un clic |
| `OMITIDO` | No se ejecutó (bloqueo en pre-check o lote detenido) |

Cada transición se escribe en la BD **antes** de actuar, para poder reanudar.

### 4.3 Detección de falla (acordado)

**Falla = el switch deja de responder a la app por su IP de gestión.** Se comprueba con:

1. La sesión SSH abierta sigue viva (se envía un comando inocuo).
2. Se abre **una sesión SSH nueva** (prueba que el acceso sigue disponible para cualquiera).
3. Ping ICMP como dato adicional (no decisivo: muchos clientes lo bloquean).

Se reintenta durante un periodo de gracia (por defecto 60 s) para no confundir un STP
reconvergiendo con una caída.

### 4.4 Lotes

- **Canario**: primero 1 switch; hay que verlo `POR_CONFIRMAR` antes de seguir (o automático).
- **Lotes** de N switches (por defecto 5) en paralelo.
- **Umbral de paro**: si fallan ≥ X switches (por defecto 1), no se inicia el siguiente lote.
- **Confirmación masiva**: «Confirmar todos los verificados» con un clic.

---

## 5. Red de seguridad: cómo regresa cada switch a su configuración original

Se usan **capas**, de la mejor a la última, y se elige por switch según lo que detecte el
pre-check:

| Capa | Mecanismo | Interrupción | Cuándo actúa |
|---|---|---|---|
| A | **Rollback nativo con temporizador** (commit-confirm del propio switch) | Ninguna | Si nadie confirma a tiempo, aunque la app esté caída |
| B | **Reinicio programado** sin guardar (`reload in N`) | Reinicio (3–5 min) | Solo si la casilla «permitir reinicio» está marcada |
| C | **Deshacer desde la app** (comandos inversos o config previa) | Ninguna | Solo si la app todavía llega al switch |

### Mecanismos por plataforma (todo **a validar en laboratorio** antes de habilitar)

| Plataforma | Capa A (nativa) | Capa B (reinicio) | Notas |
|---|---|---|---|
| Aruba AOS-CX | `checkpoint auto <min>` → confirmar con `checkpoint auto confirm` | `reload` programado no necesario | El mejor caso |
| Cisco IOS-XE (Catalyst 3650/3850/9000) | `archive` + `configure terminal revert timer <min>` → `configure confirm` | `reload in <min>` / `reload cancel` | Requiere `archive path` (preparación única, con consentimiento) |
| Cisco IOS clásico (2960/3560/3750) | Igual que IOS-XE **si la imagen lo soporta** (se detecta) | `reload in <min>` / `reload cancel` | En imágenes LAN Lite/antiguas puede no existir |
| Cisco Nexus | `checkpoint` + `rollback running-config checkpoint` (manual) | — | Temporizador propio vía *scheduler*: fase posterior |
| Cisco Catalyst 1200/1300, CBS350, SG300/350 | No tiene | A confirmar en laboratorio | Probable: solo capas B o C |
| Aruba AOS-S (2530/2930/3810/5400) | No tiene | `reload after <min>` (cancelación a confirmar) | |
| Alcatel AOS 6/8 (OS6860…) | Esquema working/certified con *rollback-timeout* (a evaluar) | `reload … in <hh:mm>` / cancelar | |

**Regla de seguridad de la capa B:** solo se ofrece si el running-config es igual al
startup-config antes del cambio. Si no lo es, reiniciar perdería cambios de otra persona; el
pre-check lo avisa y la casilla se desactiva para ese switch.

**Si un switch no tiene capa A y no se permite reinicio**, la app lo muestra en rojo en la
vista previa: *«este switch no tiene red de seguridad si pierde gestión»*, y pide una
confirmación explícita adicional para incluirlo.

**Ventana de confirmación**: el temporizador se arma con la ventana elegida (por defecto
10 min). Si no confirmas a tiempo, el switch se revierte solo. La app avisa antes de que expire
y permite extenderla.

---

## 6. Guardas (lo que la app se niega a hacer)

### 6.1 Protección de la gestión

En el pre-check se calcula la **ruta de gestión** de cada switch:

- **Gestión por SVI**: la VLAN de la IP de gestión (`interface VlanX`) y el puerto por el que
  sale hacia el gateway / hacia la app (tabla ARP + tabla MAC).
- **Gestión por interfaz**: el puerto L3 o `mgmt0` que tiene la IP.

Bloqueos (se pueden forzar solo con una confirmación especial y la capa A o B activas):

- Borrar la VLAN de gestión o quitarla del trunk de uplink.
- Shutdown del puerto de uplink o del puerto de gestión.
- Cambiar la VLAN de acceso del puerto por donde llega la gestión.

### 6.2 Guardas de sintaxis peligrosa

- Cisco: **nunca** `switchport trunk allowed vlan X` sin `add` / `remove` (reemplaza la lista
  completa: causa clásica de caídas). Las plantillas solo usan `add` / `remove`.
- No tocar VLAN 1 ni las reservadas (1002–1005 en Cisco). Rango válido 2–4094.
- Asignar VLAN de acceso solo a puertos que ya están en modo acceso (si es trunk, se bloquea).
- Borrar una VLAN con puertos activos: aviso con la lista de puertos afectados.
- Nombres y descripciones: se limpian (sin comillas ni caracteres de control, longitud máxima).

### 6.3 Idempotencia

Antes de aplicar, el plan se recalcula contra el estado real: si la VLAN ya existe o ya está
en el trunk, ese paso se marca como *sin cambio*.

---

## 7. Plantillas por plataforma (borrador, **a validar en laboratorio**)

| Operación | Cisco IOS / IOS-XE / NX-OS | Cisco SMB (1200/1300/CBS/SG) | Aruba AOS-S | Aruba AOS-CX | Alcatel AOS 8 |
|---|---|---|---|---|---|
| Crear VLAN | `vlan 120` · `name X` | `vlan database` · `vlan 120` · `interface vlan 120` · `name X` | `vlan 120` · `name "X"` | `vlan 120` · `name X` | `vlan 120 name "X"` |
| Borrar VLAN | `no vlan 120` | `vlan database` · `no vlan 120` | `no vlan 120` | `no vlan 120` | `no vlan 120` |
| VLAN a trunk | `int P` · `switchport trunk allowed vlan add 120` | igual | `vlan 120 tagged P` | `int P` · `vlan trunk allowed 120` | `vlan 120 members port P tagged` |
| Quitar de trunk | `… allowed vlan remove 120` | igual | `no vlan 120 tagged P` | `no vlan trunk allowed 120` | `no vlan 120 members port P` |
| VLAN de acceso | `int P` · `switchport access vlan 120` | igual | `vlan 120 untagged P` | `int P` · `vlan access 120` | `vlan 120 members port P untagged` |
| Descripción | `int P` · `description X` | igual | `interface P name "X"` | `int P` · `description X` | `interfaces P alias "X"` |
| Shutdown | `int P` · `shutdown` / `no shutdown` | igual | `interface P disable` / `enable` | `shutdown` / `no shutdown` | `interfaces P admin-state disable` / `enable` |

Alcatel AOS 6 usa sintaxis distinta (`vlan 120 port default P`, `vlan 120 802.1q P`); va en su
propia plantilla. Para cada operación se genera también el **comando inverso**, calculado con el
estado previo (ej. el inverso de «acceso a VLAN 120» es «acceso a la VLAN que tenía antes»).

---

## 8. Usuarios, credenciales y red

### 8.1 Usuarios

- Cuentas locales; contraseñas con **scrypt** (biblioteca estándar de Python), nunca reversibles.
- Al primer arranque se crea el administrador.
- Roles: **Administrador** (usuarios y todo), **Operador** (ejecuta cambios en sus proyectos),
  **Lector** (solo ve).
- Cada proyecto tiene dueño y puede compartirse con otros usuarios con un rol.
- Bloqueo temporal tras 5 intentos fallidos; cierre de sesión por inactividad.
- Bitácora de inicios de sesión y de cada acción relevante.

### 8.2 Credenciales de los switches

- Se guardan como **perfiles de credenciales** (usuario, contraseña, enable, tipo de acceso,
  llave SSH) asignables a switches o grupos.
- Cifrado **AES-256-GCM**. La llave maestra vive en el **almacén seguro del sistema operativo**
  (Administrador de credenciales de Windows / Llavero de macOS), no en la base de datos ni en
  archivos de la app.
- Nunca aparecen en pantalla después de guardarse, ni en logs, reportes, exportaciones o raw
  logs (se enmascaran).
- Límite honesto: quien tenga la sesión de Windows del equipo y conozca el diseño podría
  descifrarlas. Si la app pasa a un servidor compartido, la llave se derivará de la contraseña de
  cada usuario.

### 8.3 Puertos y conexiones (mínimo indispensable)

| Dirección | Puerto | Para qué | Por defecto |
|---|---|---|---|
| Entrada | TCP 8501 (interfaz web) | Usar la app | **Solo `127.0.0.1`** (nadie de la red la ve) |
| Entrada | TCP 443/8501 con **HTTPS** | Usarla desde otras PCs | Apagado; requiere certificado |
| Salida | TCP 22 (o el del switch) | **SSH** a switches | Sí |
| Salida | ICMP echo | **Ping** de verificación | Sí |
| Salida | TCP 443 | Actualizar base IEEE (manual) | Solo al presionar el botón |

Se desactivan: telemetría de Streamlit y su detección de IP pública (en las pruebas se vio
intentando salir a `data.streamlit.io` y `checkip.amazonaws.com`). Sin Telnet, SNMP ni HTTP.

---

## 9. Modelo de datos (nuevo)

```
users(id, username, pwd_hash, role, failed_logins, locked_until, created_at)
project_members(project_id, user_id, role)
devices(id, project_id, name, ip, port, platform, site, tags, credential_profile_id,
        mgmt_mode[svi|interface], capabilities_json, last_seen)
credential_profiles(id, owner_id, name, encrypted_blob, nonce, created_at)
changes(id, project_id, author_id, title, comment, operations_json, options_json,
        state, created_at, approved_at, finished_at)
change_targets(id, change_id, device_id, batch, state, rollback_layer, timer_expires_at,
               error, updated_at)
change_steps(id, target_id, ts, step, commands, output, ok)
backups(id, target_id, kind[running|startup], content, sha256, created_at)
audit_events(id, ts, user_id, action, object, detail)
schema_version(version)
```

Las migraciones son numeradas y automáticas al arrancar (como ya se hizo con `mac_list`).

---

## 10. Calidad, pruebas y liberación por etapas

### 10.1 Pruebas

| Nivel | Qué cubre |
|---|---|
| Unitarias | Plantillas por plataforma (salidas exactas esperadas), comandos inversos, guardas, máquina de estados |
| **Switch simulado** | Un switch falso con running/startup en memoria que entiende las 4 operaciones, temporizadores y **pierde la gestión** cuando se le quita su VLAN: prueba flujos completos con rollback, lotes detenidos y motor caído a la mitad |
| SSH real local | Servidores SSH de prueba (como los de hoy) |
| **Laboratorio (3 switches)** | Matriz operación × plataforma × falla, con fallas provocadas a propósito (quitar la VLAN de gestión del uplink, apagar el uplink, cortar la laptop a mitad del cambio) |
| Integración continua | GitHub Actions en cada cambio: ruff + mypy + pytest en Windows y Linux, Python 3.11 y 3.14 |

### 10.2 Liberación

| Fase | Contenido | Escritura en switches |
|---|---|---|
| F0 Cimientos ✅ | **Pruebas de regresión de la visibilidad**, CI, migraciones versionadas, endurecer Streamlit (solo localhost, sin telemetría), demo y corrección de NX-OS | No |
| F1 Usuarios y bóveda | Login, roles, proyectos por usuario, credenciales cifradas, inventario persistente, más modelos Cisco (lectura), motor como proceso aparte | No |
| F2 Cambios en simulación | Objeto Cambio, plantillas, guardas, vista previa, ejecución contra el switch simulado | Solo simulado |
| F3 Laboratorio | Ejecución real **solo en switches etiquetados `lab`**, detección de capacidades y rollback por plataforma | Solo `lab` |
| F4 Producción controlada | Se quita la restricción `lab` por plataforma, una vez que esa plataforma pasa la matriz de laboratorio | Sí, por plataforma validada |

Una plataforma que no se pudo probar en laboratorio **no** se habilita para escritura.

---

## 11. Preguntas abiertas

1. Modelo exacto y versión de IOS / IOS-XE de los 3 Catalyst de laboratorio (la app lo leerá
   con `show version` en F1 para decidir el mecanismo de rollback).
