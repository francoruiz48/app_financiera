# Mis Finanzas

Aplicación web privada y adaptable a Android. Se ejecuta íntegramente en Docker; no requiere instalar Android Studio, Node, Python ni una base de datos en la computadora.

## Iniciar

1. Instalá y abrí Docker Desktop.
2. Desde esta carpeta, ejecutá:

   ```powershell
   docker compose up --build -d
   ```

3. En la computadora, abrí [http://localhost:8080](http://localhost:8080).
4. En Android, conectá el teléfono a la misma red Wi-Fi. Buscá la dirección IPv4 de la computadora con `ipconfig` y abrí `http://DIRECCION-IP:8080` en Chrome. Por ejemplo, `http://192.168.1.20:8080`. Si Windows pregunta, permití Docker en la red privada.
5. En Chrome, elegí **Agregar a pantalla principal** para crear un acceso directo junto a tus apps.

## Incluye

- Registro único de ingresos, egresos, reintegros y rendimientos cobrados.
- Edición de movimientos y selección múltiple con suma y neto por moneda; las transferencias se editan/eliminan como pareja.
- Transferencias con dos movimientos enlazados, guardados en una única transacción.
- Cuentas con moneda y saldo inicial; saldos calculados desde los movimientos.
- Edición del nombre y saldo inicial de las cuentas.
- Nomencladores configurables para monedas, categorías, tipos de cuenta y tipos de inversión. Los formularios usan esos valores como listas desplegables.
- Presupuestos mensuales por categoría, calculados contra egresos menos reintegros.
- Objetivos de ahorro.
- Instrumentos de inversión, tenencias, valuaciones manuales y registro de compras, ventas, distribuciones y comisiones.
- Panel con gráfico de torta por categorías y filtros de mes/año; filtros de movimientos.
- Exportación de un libro `.xlsx` con las tablas de movimientos, cuentas, inversiones, presupuestos, objetivos y nomencladores.
- Importación de movimientos desde `.xlsx` o `.csv`, con detección de encabezados, macheo manual de columnas, vista previa y validación antes de guardar.
- Menú lateral hamburguesa en el teléfono y barra de navegación inferior fija.
- Base SQLite persistente en un volumen Docker. Reiniciar el contenedor conserva los datos.

## Comandos útiles

```powershell
docker compose logs -f       # ver el registro del servicio
docker compose stop          # detenerlo sin borrar datos
docker compose start         # volver a iniciarlo
docker compose down          # retirar el contenedor, conservando el volumen
```

Los datos quedan en el volumen `finanzas_data`. El acceso solicita usuario y contraseña, y la sesión persiste durante 30 días en una cookie protegida. Cada usuario tiene sus datos aislados en su propia base. Usala en tu red privada; antes de publicarla fuera de esa red, configurá HTTPS y acceso remoto seguro.

## Acceso, correo y QR

Cada usuario tiene su espacio financiero independiente: movimientos, cuentas, inversiones, presupuestos, metas y nomencladores no se comparten. En el primer inicio se configura la primera cuenta. Para crear otra, usá el enlace del inicio de sesión. La sesión se conserva por 30 días en una cookie `HttpOnly`; cerrar sesión la revoca. El perfil y sus opciones están debajo del avatar con la inicial del usuario, en la barra lateral o en el menú móvil.

Para verificar el correo al registrar un usuario y habilitar la recuperación de contraseña:

1. En Railway, creá una cuenta de Resend y verificá el dominio desde el que vas a enviar.
2. Creá una API key y agregá las variables `RESEND_API_KEY` y `RESEND_FROM` al servicio. `RESEND_FROM` debe usar una dirección de ese dominio verificado, por ejemplo `Finance Tracker <cuentas@tudominio.com>`.
3. Redesplegá el servicio. La app usa la API HTTPS de Resend para enviar códigos de verificación y enlaces de recuperación; si `RESEND_API_KEY` no está definida, usa SMTP como alternativa para entornos que lo permitan.

Para usar Gmail por SMTP en Docker local, configurá `SMTP_USER` y una contraseña de aplicación en `SMTP_PASSWORD`. Railway bloquea SMTP saliente en los planes Free, Trial y Hobby; en esos planes usá una API de correo por HTTPS.

Desde el menú del perfil podés generar un QR de acceso de un solo uso, válido durante dos minutos. Si abriste la app como `localhost`, ingresá en el diálogo la IP local de la computadora para que el teléfono alcance el servicio.

El registro de usuarios está habilitado por defecto. Para desactivarlo, configurá ALLOW_REGISTRATION=false en .env o en las variables del servicio y reiniciá la app. Definí BASE_URL con la dirección canónica de la app; al exponerla fuera de tu red local, usá un proxy HTTPS (por ejemplo Caddy) y configurá esa URL con https://. El servicio sigue escuchando en el puerto 8080 para permitir acceso desde el teléfono dentro de tu red privada.
