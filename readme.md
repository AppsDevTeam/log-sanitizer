# ADT Log Sanitizer

Odstraní citlivá data z payloadu, než se uloží do logu.

```
composer require adt/log-sanitizer
```

## Proč

Request/response logy, auditní záznamy a transakční logy ukládají obsah,
který složil někdo jiný — takže dopředu nevíš, co v něm bude. Do logu se tak
běžně dostane token, heslo z formuláře nebo číslo karty a leží tam po celou
dobu retence, čitelné pro každého, kdo má na tabulku přístup.

Balíček je bez závislostí (jen `ext-mbstring`), aby ho mohla použít knihovna,
presenter i konzolový příkaz bez ohledu na framework.

## Použití

```php
$sanitizer = new SensitiveDataSanitizer();

// pole i vnořená struktura
$sanitizer->sanitize(['email' => 'a@b.cz', 'password' => 'Tajne123']);
// => ['email' => 'a@b.cz', 'password' => '***']

// surové tělo requestu: JSON dovnitř, JSON zpátky
$sanitizer->sanitizeJson($httpRequest->getRawBody());

// hlavičky: nositele přístupu vyhodí úplně
$sanitizer->sanitizeHeaders($headers);
```

Klíče zůstávají, mění se jen hodnoty — v logu má být vidět, **že** pole
přišlo, jen ne s čím.

## Maskování podle názvu klíče

Název se rozpadne na slova (`camelCase` i `snake_case`) a pak:

- termín od 5 znaků se hledá jako **podřetězec** — `password` zabere i na
  `passwordConfirm`, `token` na `accessToken`
- kratší termín musí trefit **celé slovo** — `pin` zabere na `card_pin`,
  ale **ne** na `shippingAddress`

To druhé je důvod, proč tu není čistě podřetězcová shoda: `str_contains('shipping', 'pin')`
je `true`, takže naivní implementace zamaskuje doručovací adresu a v logu
zůstane díra, o které nikdo neví. Totéž `company` vs. `pan`.

Vlastní klíče:

```php
$sanitizer->addSensitiveKeys('rodneCislo', 'iban');

// escape hatch, když porovnání podle slov nestačí
new SensitiveDataSanitizer(sensitivePatterns: ['/^x-internal-/i']);
```

## Hodnoty bez stabilního názvu klíče

Když hodnota vzniká za běhu a může se objevit kdekoli — typicky vydaný token —
zaregistruj ji a zmizí i z nesouvisejících polí a z textu:

```php
$token = $this->tokenService->create(...);
$sanitizer->hideValue($token);
$this->sendJsonResponse(['token' => $token]);
```

Hodnoty krátší než 8 znaků se ignorují, jinak by zamaskovaly půl logu.

## Čísla karet

Zapnuté ve výchozím stavu. Hledá v hodnotách 13–19 ciferná čísla (i s mezerami
a pomlčkami), ověří **Luhnovou kontrolou** a nechá poslední čtyři číslice:

```php
$sanitizer->sanitize('platba kartou 4111 1111 1111 1111');
// => 'platba kartou ************1111'
```

Luhn je tam proto, aby se nemaskovalo každé delší číslo — objednávky, EAN
ani IČ neprojdou.

**Samotný Luhn ale nestačí:** projde jím náhodou každé desáté číslo. Časová
značka `20250909095540` má 14 cifer, spadá do rozsahu PAN, a bez další
kontroly by se v 10 % případů zamaskovala — měřeno na 20 000 reálných
značkách. Sanitizer proto vylučuje řetězce, které vypadají jako `YYYYMMDDHHMMSS`
nebo jako unixový čas v milisekundách. Žádné karetní schéma nezačíná `19xx`
ani `20xx`, takže tím o skutečné karty nepřijdeš.

Ze stejného důvodu se ignorují **číslice desetinných čísel** — za desetinnou
tečkou i před ní. Souřadnice a měřítka z canvasu (fabric.js, SVG `transform`)
mají za tečkou 14–17 cifer: z `113.36999999999999` (chyba zaokrouhlení v JS)
by bez toho bylo `36999999999999` — platný Luhn, prefix DinersClub, planý
poplach. Tečka na konci věty za PANem (bez číslice za ní) maskování nebrání.

Už maskovaný PAN z terminálu (`************1111`) zůstává, jak přišel.

U dat, kde by maskování vadilo, se dá vypnout: `withoutCardNumberMasking()`.

## Karetní klíče

Klíče `pan` a `card_number` (včetně `MaskedPAN`, `cardNumber`…) se
**nenahrazují paušálně**, ale jejich hodnota projde zkrácením:

```php
['PAN'       => '4111111111111111']  =>  ['PAN'       => '************1111']
['MaskedPAN' => '************3035']  =>  ['MaskedPAN' => '************3035']
```

Zkrácení je metoda, kterou PCI DSS připouští, a poslední čtyřčíslí je potřeba
k párování a reklamacím — paušální `***` by je zničilo bez jakéhokoli zisku.
Když číslo pod takovým klíčem neprojde Luhnem, zamaskuje se celé; při vypnutém
maskování karet neprojde vůbec.

SAD (`cvv`, `pin`, `track`…) se naopak maskuje vždy celý — ten se ukládat
nesmí ani zkrácený.

## Rozpoznání schématu a upozornění

PAN má strukturu podle ISO/IEC 7812 a schémata mají charakteristické prefixy
a délky (Visa `4…`, MasterCard `51–55` a `2221–2720`, Amex `34`/`37`…).
Prefix zúží falešné shody **8,2×** — z 10 % na 1,2 % měřeno na časových
značkách a náhodných ID.

**Maskuje se přesto široce, jen podle délky a Luhna.** Seznam prefixů stárne:
dvojková řada MasterCard přišla až v roce 2017 a regexy, které ji neměly,
tiše propouštěly platné karty. U sanitizeru je falešně negativní shoda dražší
než falešně pozitivní.

Prefix se proto používá k něčemu jinému — k **upozornění s vysokou jistotou**:

```php
$sanitizer->onCardNumberDetected(function (string $scheme, int $length, string $path): void {
    $this->logger->warning("V payloadu byl nemaskovaný PAN ($scheme, $length cifer) v klíči $path.");
});
```

Listener dostane název schématu, délku a cestu ke klíči (`products[12].ean`,
u holého řetězce prázdnou), **nikdy hodnotu** — jinak by varování
bylo dalším místem, kde PAN uniká. Bez cesty se nález v zamaskovaném logu hledá
naslepo. Názvy klíčů posílá klient, takže se v cestě nahradí každý kandidát
na PAN i registrovaná tajemství. Listener se dvěma parametry funguje dál. Smysl je nemaskovat potichu: PAN v logu
znamená rozbitou integraci výš a někdo se to musí dozvědět, jinak zůstane
databáze čistá a zdroj posílá PAN dál i jinam.

U dat, která skládáte sami (odpověď vlastního API, request posílaný jinam), upozornění
nedává smysl — PAN by v nich mohl být jen tak, že dřív přišel některým vstupem, a ten
už se kontroloval. Pro ně je `withoutCardNumberAlert()`: kopie, která dál maskuje, jen
neupozorňuje. Tajemství z `hideValue()` přebírá jen ta registrovaná do chvíle vytvoření
kopie, takže ji vytvářejte až těsně před použitím.

Rozpoznání jde použít i samostatně:

```php
SensitiveDataSanitizer::detectCardScheme('4111111111111111');   // 'Visa'
SensitiveDataSanitizer::detectCardScheme('20260831054055');     // null
```

## Osobní údaje

E-mail, telefon, IBAN a číslo účtu nejsou tajemství, ale v logu s celou retencí
ležet nemají (GDPR, minimalizace). **Vypnuté ve výchozím stavu** — projekt, který
v logu dohledává požadavky podle e-mailu, o to nesmí přijít bez vědomí. Zapnutí:

```php
new SensitiveDataSanitizer(maskPersonalData: true);

// nebo kopie sdílené služby, třeba jen pro request log
$sanitizer->withPersonalDataMasking();
```

Hodnota se **zkracuje, nenahrazuje paušálně** — v logu zůstane to, co je potřeba
k diagnostice, a ne to, co identifikuje člověka:

| druh | příklad | v logu | proč zůstává |
|---|---|---|---|
| e-mail | `jan.novak@example.com` | `***@example.com` | doména ukáže překlep (`gmial.com`) nebo firemní adresu |
| telefon | `+420 777 123 456` | `+*** *** *** 456` | poslední tři číslice k ověření s klientem, `+` a oddělovače ukážou formát |
| IBAN | `CZ65 0800 0000 1920 0014 5399` | `CZ** **** **** **** **** 5399` | země a poslední čtyři |
| číslo účtu | `19-2000145399/0800` | `**-******5399/0800` | poslední čtyři a kód banky (identifikuje banku, ne člověka) |

Z krátkého čísla se poslední číslice neukážou — ukazují se, jen když jich zůstane
zamaskováno aspoň stejně. Opakované maskování nic nerozbije (`******5399` zůstane).

### Podle klíče

Výchozí klíče (`DEFAULT_PERSONAL_DATA_KEYS`) se porovnávají stejně jako citlivé:
`email`, `mail`, `phone`, `tel`, `mobile_number`, `msisdn`, `iban`, `account_number`,
`bank_account` — tedy i `customerEmail`, `phone_number`, `bankAccountNumber`.
Klíč končící slovem `id`/`ids` (`phone_id`, `bankAccountId`) nese odkaz na záznam,
ne údaj, a zůstává celý.

Hodnota, která pod takovým klíčem nevypadá jako údaj, zůstává: e-mail bez `@`
(`email_template: "welcome"`), datum a čas (`phone_verified_at`), číslo kratší
než 6 číslic (`phone_country_code: "+420"`). Citlivý klíč má přednost —
`email_token` se maskuje celý.

Vlastní klíče:

```php
$sanitizer->addPersonalDataKeys(PersonalDataType::Phone, 'contact');

// nebo celá sada
new SensitiveDataSanitizer(maskPersonalData: true, personalDataKeys: ['email' => ['email', 'login']]);
```

### Podle obsahu

Kdekoli v textu (poznámka, query string, chybová hláška) se najde:

- **e-mail** — lokální část bez `=`, `&`, `?` a `/`, aby v `email=jan@example.com`
  zůstal název parametru; i s diakritikou a IDN doménou (`jiří@příklad.cz`)
- **IBAN** — jen velkými písmeny a s platným kontrolním součtem (mod 97); malá
  písmena mají i hexadecimální hashe a každý 97. by součtem prošel. Maskuje se
  před kartami: IBAN po čtveřicích obsahuje kandidáta na PAN a každý desátý
  vyvolal planý poplach
- **telefon** — jen v mezinárodním tvaru s `+`, od 8 číslic do 22 znaků (i s linkou
  nad 15 číslic E.164)

Číslo účtu a telefon bez předvolby se z textu spolehlivě poznat nedají — od čísla
objednávky nebo časové značky je nic neodliší. Ty pokrývá jen klíč; když chodí
pod jiným názvem, přidej ho přes `addPersonalDataKeys()`.

Jméno, adresa ani datum narození se nezkracují — nemají tvar, podle kterého by
šlo zkrátit smysluplně. Kde vadí, patří do `addSensitiveKeys()` (celá hodnota pryč).

## Prázdné hodnoty

Prázdná hodnota (`null`, `''`, `[]`) se nemaskuje ani pod citlivým klíčem —
skrýt není co a v logu je rozdíl mezi „pole bylo prázdné" a „pole mělo
hodnotu" diagnosticky užitečný.

## Co ještě dělá s řetězci

- **neplatné UTF-8** převede — jinak útočný request rozbije `json_encode()`
  při zápisu logu a log se neuloží vůbec
- **řídicí znaky** odstraní; `\n` a `\t` nechá
- totéž platí pro **názvy klíčů** — nevalidní UTF-8 v názvu pole rozbije
  `json_encode()` stejně jako v hodnotě; maskování se na klíče neaplikuje
- **base64 nad 255 znaků** nahradí `md5:<hash>` — obrázky a přílohy log
  jen nafukují, hash stačí k rozpoznání, že šlo o tentýž obsah. Platí i pro
  base64 zalomené do řádků (MIME po 76, PEM po 64 znacích; zalomení musí být
  pravidelné) a pro **data URI**, kde media typ zůstane:
  `data:image/png;base64,md5:<hash>`
- **celý SVG dokument** (volitelně s XML deklarací a DOCTYPE) nahradí taky
  `md5:<hash>` — kromě velikosti hlavně proto, že souřadnice oddělené mezerami
  a mínusy (`310 239 -211 23 127`) splývají v kandidáta na PAN a každý desátý
  projde Luhnem; plánek s desítkami objektů tak vyvolával planý poplach skoro
  pokaždé. Fragment nebo text, který SVG jen obsahuje, se prohledává dál

## Testy

```
make test
```
