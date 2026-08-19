# Lösning — Övning 3.3: Dekryptera det hemliga meddelandet

**Applikation:** jordgubben (Strawberry Secret Vault), .NET 10-konsolapp
**OWASP-kategori:** A04:2025 – Cryptographic Failures

## 1. Krypteringsmetod

Applikationen använder **symmetrisk** kryptering: **AES-256-GCM** med en nyckel som härleds ur
ett lösenord via **PBKDF2-HMAC-SHA512** (150 000 iterationer, 32-byte nyckel).

Så här avgjorde jag det i koden:
- `Program.cs` rad 72 och 154: `new AesGcm(key, tagSize)` — klassen `AesGcm` är en symmetrisk
  AEAD-konstruktion; samma nyckel används för att kryptera och dekryptera.
- `Program.cs` rad 68 och 153: `Rfc2898DeriveBytes.Pbkdf2(password, salt, iterations,
  HashAlgorithmName.SHA512, 32)` — krypteringsnyckeln härleds ur ett lösenord med PBKDF2.
- `appsettings.json`: `"Algorithm": "AES-256-GCM"`, `"Kdf": "PBKDF2"`.
- Det finns inga nyckelpar och ingen `RSA`/asymmetrisk klass någonstans, vilket utesluter
  asymmetrisk kryptering.

## 2. Arbetsgång

1. Byggde och körde appen (`dotnet run`). Huvudmenyn visar bara "1) Encrypt new message" — ingen
   synlig dekrypteringsfunktion, så meddelandet går inte att läsa rakt av.
2. Kartlade nyckelhanteringen genom att söka efter `password`, `secret`, `key`, `const` och läsa
   `README.md`, `appsettings.json` och `Program.cs`.
3. **Spår 1** — `appsettings.json`, nyckeln `SecretPhraseB64` (rad 11) = `a3VyZGlza2Fyw6R2ZW4=`.
   Base64-avkodning ger frasen `kurdiskaräven`. I `Program.cs` rad 40 jämförs användarens
   inmatning mot den frasen och kör då den dolda `DecryptFlow`. Menyn döljer alltså bara valet.
4. **Spår 2** — `Program.cs` rad 98–99 skriver användarens lösenord till `password.b64` i *samma
   mapp* som chiffertexten, och rad 120–123 läser tillbaka det vid dekryptering. Filen
   `data/20250826_210423714/password.b64` = `SjByZGd1YmIzbiEyMDI1`, base64-avkodat
   `J0rdgubb3n!2025`. Lösenordet ligger alltså bredvid det krypterade meddelandet.
5. La meddelandemappen under `data/` (sökvägen byggs i `Program.cs` rad 31–32: projektroten +
   `data`).
6. Dekrypterade med appens egen funktion: körde `dotnet run`, skrev in den hemliga frasen
   `kurdiskaräven` för att låsa upp dekrypteringsläget, valde mappen (`1`), varpå appen läste
   `password.b64`, härledde nyckeln med PBKDF2 och skrev ut klartexten.

## 3. Meddelandet

> Grattis, ni har lyckats dekryptera meddelandet! 🎉 Det här visar att ni kan analysera kod,
> hitta dolda funktioner och förstå hur kryptering fungerar i praktiken. 💻🔐 Kom ihåg: Riktig
> säkerhet bygger aldrig på att gömma koden – utan på stark kryptering, korrekt nyckelhantering
> och god design.

## 4. Motivering

**Vilket kryptografiskt fel gör applikationen?** Själva algoritmen (AES-256-GCM + PBKDF2) är
korrekt, men nyckelhanteringen är trasig: lösenordet som krypteringsnyckeln härleds ur lagras i
klartext (base64) i `password.b64` bredvid chiffertexten, och frasen som låser upp
dekrypteringen ligger base64-kodad i `appsettings.json`. Base64 är kodning, inte kryptering, så
båda hemligheterna är i praktiken oskyddade.

**Varför hör det hemma i A04 Cryptographic Failures?** A04:2025 handlar sällan om knäckta
algoritmer utan om fel *runt* kryptografin som exponerar känslig data — däribland nycklar och
hemligheter som lagras eller hanteras felaktigt. Här skyddar den starka chiffern ingenting,
eftersom nyckelmaterialet ligger tillsammans med datan och åtkomsthemligheten ligger i
klartext-config. Konfidentialiteten bygger på att gömma (security by obscurity) i stället för på
nyckelskydd.

**Vilken exakt kodändring hade stoppat mig?**
- I `Program.cs`: ta bort raderna 98–99 som skriver `password.b64`. Lösenordet ska aldrig
  persisteras bredvid chiffertexten — det ska matas in av användaren vid dekryptering och bara
  leva i minnet.
- I `appsettings.json`: ta bort `SecretPhraseB64`. En hemlighet som följer med i appens config
  (och ligger kvar som klartextsträng i den kompilerade assemblyn) är inte skyddad. Flytta den
  till **dotnet user-secrets** under utveckling och till ett **nyckelvalv** (t.ex. Azure Key
  Vault) eller en miljövariabel i produktion, och läs den via **IConfiguration**.
