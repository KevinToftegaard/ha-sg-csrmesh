# SG LEDDim (CSRmesh) til Home Assistant

Styr SG Smart LEDDim-dæmpere (fx LEDDim Smart Push, `@MK…`) direkte over Bluetooth fra Home Assistant, uden SG-gateway. Dæmperne taler Qualcomms CSRmesh, og integrationen bruger HA's egen Bluetooth, så den virker både med Bluetooth i serveren og med ESPHome Bluetooth-proxyer.

Afprøvet: LEDDim Smart Push (Gen2, `@MK`), passphrase 1234, tænd, sluk, dæmp og status.

## Installation via HACS
HACS > menu > **Custom repositories** > tilføj denne repo-URL med typen **Integration**, installér **SG LEDDim (CSRmesh)** og genstart HA.

## Krav
- HA skal have mindst én Bluetooth-adapter, der **kan forbinde**: indbygget/USB-Bluetooth i serveren, eller en ESP32 med ESPHome `bluetooth_proxy` og `active: true` (se nederst).
- Kun én dæmper skal være inden for rækkevidde. Dæmperne sender beskederne videre til hinanden.
- Luk SG-appen på telefonen, mens HA styrer (en dæmper kan kun have én forbindelse ad gangen).

## Manuel installation
1. Kopiér mappen `sg_csrmesh` til `/config/custom_components/` på HA-serveren (fx med Samba, File editor eller Studio Code Server). Bagefter skal stien være `/config/custom_components/sg_csrmesh/manifest.json`.
2. Genstart Home Assistant.
3. Gå til **Indstillinger > Enheder og tjenester > Tilføj integration** og søg efter **SG LEDDim**.
4. Udfyld felterne:
   - **Passphrase**: `1234`, medmindre Network Isolation er slået til i SG-appen.
   - **Location id**: dit hjems location id, fx `0x1A2B`. Find det med `tools/sg_test.py listen`.
   - **Dæmpere**: én pr. linje som `Stue = 0x8012` (navn = mesh id). Mesh id'erne finder du også med `listen`.
   - **Bridge**: lad den stå tom (så bruges den dæmper med stærkest signal), eller skriv en dæmpers MAC-adresse.
5. Hver dæmper bliver en `light`-entitet med tænd, sluk og dæmp.

Indstillingerne kan ændres senere under integrationens **Konfigurer**.

## Fejlfinding
Slå debug-log til i `configuration.yaml`:
```yaml
logger:
  logs:
    custom_components.sg_csrmesh: debug
```
Handlingen **SG LEDDim: Find SG-enheder** (`sg_csrmesh.discover`) spørger meshen efter navne og skriver svarene i loggen.

## ESP32 som Bluetooth-proxy (ESPHome)
```yaml
esp32:
  board: esp32dev
  framework:
    type: esp-idf

wifi:
  ssid: !secret wifi_ssid
  password: !secret wifi_password

api:
ota:
  - platform: esphome

esp32_ble_tracker:
  scan_parameters:
    active: true

bluetooth_proxy:
  active: true
```
Nemmest er at flashe en færdig proxy fra esphome.github.io/bluetooth-proxies med Chrome og et USB-kabel.

## Testværktøj til PC
`tools/sg_test.py` scanner, lytter og styrer dæmperne fra en Windows-/Linux-PC, og finder mesh id og location id. Se [tools/README.md](tools/README.md).

## Tak til
- [nkaminski/csrmesh](https://github.com/nkaminski/csrmesh): CSRmesh-krypto og pakkeformat (LGPL-3.0).
- [fiskentnt/com.sgsmart.csrmesh](https://github.com/fiskentnt/com.sgsmart.csrmesh): SG's beskeder (FF03, FF04, FF05, FF10, FF11) og GATT-detaljer.

Uofficiel og eksperimentel. Ikke tilknyttet SG Armaturen. Kun afprøvet med LEDDim Smart Push (Gen2); andre SG CSRmesh-produkter virker måske, men er ikke testet.

**Sikkerhed:** Med standard-passphrasen 1234 kan alle inden for Bluetooth-rækkevidde styre dæmperne. Slå Network Isolation til i SG-appen for at undgå det, og skriv så den nye passphrase i integrationen.

## Licens
LGPL-3.0, se `LICENSE` og `COPYING`.
