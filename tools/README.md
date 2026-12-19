# SG-lysdæmpere: testscript til Windows

`sg_test.py` taler direkte med dine SG LEDDim Smart Push-dæmpere (@MK…) over Bluetooth (CSRmesh), uden gateway. Det er et **testværktøj**: protokollen for @MK er overtaget fra Homey-appen, hvis udvikler selv skriver at Push-modellen ikke er afprøvet på en rigtig enhed endnu. Vi finder ud af det nu.

## 1. Installér (én gang)

1. Installér Python 3.11 eller nyere. Enten fra python.org (sæt flueben i **Add python.exe to PATH**), eller i PowerShell:
   ```powershell
   winget install Python.Python.3.12
   ```
2. Luk og åbn PowerShell igen, og installér de to pakker:
   ```powershell
   py -m pip install bleak cryptography
   ```
3. Læg `sg_test.py` i en mappe, fx `C:\sg_lys`, og gå derind:
   ```powershell
   cd C:\sg_lys
   ```

Før hver test: **luk SG-appen helt på alle telefoner og tablets** (en dæmper kan kun have én Bluetooth-forbindelse ad gangen), og tjek at Bluetooth er slået til på laptoppen. Sid gerne tæt på en dæmper.

## 2. Find dæmperne

```powershell
py sg_test.py scan
```
Du får en liste som `@MK1A2B  AA:BB:…  RSSI -55  LEDDim Smart Push (Gen2)`. Hører den mesh-pakker i luften, fortæller den også om passphrasen 1234 passer.

## 3. Lyt og lær netværket at kende

```powershell
py sg_test.py listen
```
Scriptet forbinder til den nærmeste dæmper og lytter i 45 sekunder. Imens:
- spørger det alle enheder om deres navn (svaret giver hver dæmpers *mesh id*),
- og **du skal gerne trykke på en dæmper på væggen** et par gange, så den sender sin status. Det giver hjemmets *location id*, som alle kommandoer skal have med.

Alt det lærte gemmes i `sg_cache.json` ved siden af scriptet. Til sidst skriver det fx:
```
Location id(s): 0x1A2B
Kendte enheder (gemt i sg_cache.json):
  @MK1A2B: mesh id 0x8012, location 0x1A2B
```

## 4. Styr en dæmper

```powershell
py sg_test.py set MK1A2B on
py sg_test.py set MK1A2B off
py sg_test.py set MK1A2B 40
py sg_test.py status MK1A2B
```
Kender du mesh id og location id i forvejen, kan du give dem direkte: `--mesh-id 0x8012 --location 0x1A2B`.

Fælles valg til alle kommandoer (skrives efter kommandoen):
- `--pass 1234` netværkets passphrase (1234 er standard)
- `--via MK1234` forbind gennem en bestemt dæmper i stedet for den stærkeste
- `--scan 8` hvor mange sekunder der scannes før forbindelse

## Hvis listen ikke finder noget

- **"pakke der IKKE passer med passphrasen"**: scriptet prøver selv alle 4-cifrede koder bagefter. Finder det ingen, er **Network Isolation** slået til i SG-appen, og passphrasen er en lang hemmelig kode. Så er der to veje: slå Network Isolation fra i SG-appen (så går den tilbage til 1234, men alle dæmpere skal sættes op igen i appen), eller vi går over til SG Smart Gateway 3.0 Hybrid med Matter.
- **Ingen pakker overhovedet**: kør `listen` igen og tryk på dæmperen mens den lytter. Prøv også `--via` med en anden dæmper tæt på.
- **Forbindelsen fejler**: tjek at SG-appen er lukket overalt, og prøv igen. Windows kan være lunefuld med Bluetooth: slå Bluetooth fra og til.
- **Kører med `--no-adverts`** hvis Windows klager over scanning mens den er forbundet.

## Send resultatet tilbage

Kopiér hele outputtet fra `scan`, `listen` og et `set`-forsøg ind i tråden, og send gerne `sg_cache.json` med. Så kan jeg se hvad dæmperne svarer, og rette scriptet til.

## Til de nysgerrige

Pakkeformatet er CSRmesh: AES-128-OFB med en nøgle fra SHA-256 over `passphrase\0MCP`, plus en afkortet HMAC. Kommandoen til lys er SG's `FF03` (location id, tænd/sluk, niveau 0-100), sendt til dæmperens mesh id. `raw` sender en vilkårlig payload i hex, fx `py sg_test.py raw 0000ff100000` (navneforespørgsel til alle).

Kilder: [nkaminski/csrmesh](https://github.com/nkaminski/csrmesh) og [fiskentnt/com.sgsmart.csrmesh](https://github.com/fiskentnt/com.sgsmart.csrmesh).
