# Historial de versiones

## [3.3.2] - 2026-11-30

Endurecimiento de seguridad: el SSID, que controla quien opera el punto de acceso, ya no puede actuar como comodín de `netsh` ni ejecutar código en el mapa de wardriving.

### Seguridad

- **Diccionario netsh (Alta):**
  - Antes, el SSID se usaba como nombre de perfil en `netsh wlan export|connect|delete profile name=<SSID>`, y `netsh` admite comodines en `delete profile`. Un AP con SSID `*` hacía que cada intento borrara todos los perfiles Wi-Fi guardados del analista.
  - Ahora el perfil candidato se llama `WirelessAudit_<sha256(SSID)[:16]>` y el SSID solo viaja dentro del XML (en hexadecimal y escapado).
  - Como el perfil propio del analista ya no se sobrescribe, desaparece el ciclo de exportar y restaurar.
  - La reconexión usa el nombre del perfil activo, no el SSID, y descarta nombres con comodines.
  - La verificación final exige que el enlace esté activo a través del perfil candidato (su nombre), no solo que coincida el SSID. Si el analista ya tiene guardado un perfil para esa red, Windows podía reconectarse solo con él durante la espera y una contraseña incorrecta se habría reportado como válida.
- **Mapa de wardriving (Media):**
  - El popup de Leaflet recibía el SSID como HTML, de modo que un SSID como `<img src=x onerror=…>` (28 bytes) ejecutaba JavaScript con acceso al recorrido GPS. Ahora el popup se construye con `textContent`.
  - Dentro de `<script>`, el JSON escapa `<`, `>` y `&`.
  - Se añade una `Content-Security-Policy` en `<meta>` (sin `connect-src`; `img-src` limitado a las teselas de OSM y a unpkg).
- **Leaflet:** se carga con Subresource Integrity (`sha256`, comprobado contra unpkg y jsdelivr).
- **PowerShell:** los nombres de adaptador se insertan con `ps_literal_body()`, que duplica `'` y las comillas tipográficas `‘ ’ ‚ ‛` y elimina los caracteres de control. Antes solo se quitaba `'`.
- **CSV WiGLE:** sin cambios de formato, porque WiGLE necesita el SSID literal. Se documenta en el código que no debe abrirse en una hoja de cálculo.
- **Pruebas:** `tests/test_security_hardening.py` (11 casos), incluida la ejecución real en Windows PowerShell 5.1 y pwsh 7, y la regresión del falso positivo por reconexión automática.
