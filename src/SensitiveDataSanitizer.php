<?php

declare(strict_types=1);

namespace ADT\LogSanitizer;

/**
 * Odstrani citliva data z payloadu, nez se ulozi do logu.
 *
 * Urceno pro request/response logy, auditni zaznamy a cokoliv dalsiho, kde
 * se uklada obsah, ktery slozil nekdo jiny - tedy tam, kde nejde predem
 * rict, co v nem bude.
 *
 * Zamerne BEZ zavislosti (jen ext-mbstring): pouzitelne z knihovny,
 * z presenteru i z konzole, bez ohledu na framework.
 *
 * Sluzba je request-scoped: `hideValue()` registruje tajemstvi platne pro
 * probihajici pozadavek. V klasickem PHP-FPM zivotnim cyklu je to v poradku;
 * ve dlouhozijicim workeru by se seznam prenasel mezi pozadavky, coz vede
 * nejvys k prilisnemu maskovani, nikdy k uniku.
 */
final class SensitiveDataSanitizer
{
	public const string MASK = '***';

	/**
	 * Vychozi citlive klice.
	 *
	 * Kratke termity (pod 5 znaku) se poroKvnavaji na CELE SLOVO, delsi jako
	 * podretezec - viz isSensitiveKey(). Diky tomu 'password' pokryje
	 * i 'passwordConfirm', ale 'pin' nezamaskuje 'shippingAddress'.
	 */
	public const array DEFAULT_SENSITIVE_KEYS = [
		// autentizace
		'password', 'passwd', 'pwd', 'secret', 'token', 'authorization',
		'api_key', 'private_key', 'refresh_token', 'access_token',
		// SAD - nesmi se ukladat vubec, takze cela hodnota pryc
		'cvv', 'cvc', 'cid', 'pin', 'pin_block', 'track',
		// session
		'cookie', 'session_id',
	];

	/**
	 * Klice nesouci cislo karty. Jejich hodnota se NEnahrazuje pausalne, ale
	 * projde maskovanim cisel karet - takze:
	 *
	 *   'PAN' => '4111111111111111'  ->  '************1111'
	 *   'MaskedPAN' => '************3035'  ->  bez zmeny
	 *
	 * Uz zkracene cislo z terminalu je bezpecne (PCI DSS pripousti zkraceni
	 * jako metodu) a soucasne potrebne k parovani a reklamacim, takze ho
	 * pausalni '***' jen zbytecne znicí.
	 */
	public const array CARD_NUMBER_KEYS = ['pan', 'card_number'];

	/**
	 * Vychozi klice s osobnimi udaji podle druhu (PersonalDataType). Porovnavaji
	 * se stejne jako citlive klice - 'phone' zabere i na 'phone_number'
	 * a 'mobilePhone', kratke 'tel' jen na cele slovo.
	 *
	 * Hodnota se NEnahrazuje pausalne, ale zkracuje - viz maskPersonalValue().
	 */
	public const array DEFAULT_PERSONAL_DATA_KEYS = [
		'email' => ['email', 'mail'],
		'phone' => ['phone', 'tel', 'mobile_number', 'msisdn'],
		'iban' => ['iban'],
		'account_number' => ['account_number', 'bank_account'],
	];

	/**
	 * Prefixy a delky hlavnich karetnich schemat (ISO/IEC 7812).
	 *
	 * POUZIVA SE JEN K ROZPOZNANI SCHEMATU, NE K MASKOVANI. Maskuje se
	 * schvalne siroce (delka + Luhn), protoze seznam prefixu stara: dvojkova
	 * rada MasterCard (2221-2720) prisla az v roce 2017 a regexy, ktere ji
	 * nemely, tise propoustely platne karty. U sanitizeru je falesne negativni
	 * shoda drazsi nez falesne pozitivni.
	 *
	 * Prefix se hodi na neco jineho: shoda znamena "tohle je hodne
	 * pravdepodobne skutecny PAN", coz je signal, ze je rozbita integrace
	 * vys - viz onCardNumberDetected().
	 */
	public const array CARD_SCHEMES = [
		'Visa' => '/^4\d{12}(\d{3})?(\d{3})?$/',
		'MasterCard' => '/^(5[1-5]\d{14}|2(22[1-9]|2[3-9]\d|[3-6]\d{2}|7[01]\d|720)\d{12})$/',
		'Amex' => '/^3[47]\d{13}$/',
		'Discover' => '/^(6011\d{12}|65\d{14}|64[4-9]\d{13})$/',
		'DinersClub' => '/^(30[0-5]\d{11}|3[68]\d{12})$/',
		'JCB' => '/^35(2[89]|[3-8]\d)\d{12}$/',
		'UnionPay' => '/^62\d{14,17}$/',
		'Maestro' => '/^(5018|5020|5038|5893|6304|6759|676[1-3])\d{8,15}$/',
	];

	/**
	 * Hlavicky, ktere se do logu nedostanou VUBEC (ani zamaskovane) - jejich
	 * pritomnost sama o sobe nema diagnostickou hodnotu.
	 */
	public const array DEFAULT_DROPPED_HEADERS = [
		'authorization', 'proxy-authorization', 'x-api-key', 'cookie', 'set-cookie',
	];

	/** delka, od ktere se termin porovnava jako podretezec misto celeho slova */
	private const int SUBSTRING_THRESHOLD = 5;

	/** kanonicky tvar UUID (8-4-4-4-12 hexadecimalnich znaku) */
	private const string UUID_PATTERN = '/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i';

	/**
	 * Samostatne cislo delky PANu, pripoustejici oddelovace mezi skupinami.
	 * Nesmi byt soucasti desetinneho cisla - ani za desetinnou teckou, ani
	 * pred ni. Souradnice a meritka (fabric.js, SVG transform) maji za teckou
	 * 14-17 cislic a kazde desate projde Luhnem, napr. 0.38199830073025 ->
	 * DinersClub. Skutecny PAN v desetinnem cisle nikdy nelezi; tecka za PANem
	 * na konci vety (bez cislice za ni) kandidata nevylucuje.
	 */
	private const string CARD_CANDIDATE_PATTERN = '/(?<![\d])(?<!\d\.)\d[\d \-]{11,21}\d(?![\d])(?!\.\d)/';

	/** base64 delsi nez tohle se nahradi hashem - typicky obrazky a prilohy */
	private const int BASE64_HASH_THRESHOLD = 255;

	/**
	 * Zacatek data URI s base64 obsahem: `data:image/png;base64,`. Media typ
	 * (s parametry) je volitelny a omezeny na znaky tokenu z RFC 2045, takze
	 * prefix nemuze nest libovolny text.
	 */
	private const string DATA_URI_PREFIX_PATTERN = '~^data:([a-z0-9!#$&^_.+\-]+/[a-z0-9!#$&^_.+\-]+(;[a-z0-9!#$&^_.+\-]+=[a-z0-9!#$&^_.+\-]+)*)?;base64,~i';

	/**
	 * Cely SVG dokument: volitelna XML deklarace, DOCTYPE a komentare, pak
	 * <svg ...> az po </svg> na konci. Jen fragment nebo text, ktery SVG
	 * obsahuje, se za dokument nepovazuje.
	 */
	private const string SVG_DOCUMENT_PATTERN = '/^\s*(<\?xml\b[^>]*>\s*)?(<!DOCTYPE\b[^>]*>\s*)?(<!--.*?-->\s*)*<svg[\s>].*<\/svg>\s*$/is';

	/**
	 * E-mail v textu. Lokalni cast schvalne bez `=`, `&`, `?` a `/`, ktere RFC
	 * pripousti: v query stringu (`?email=jan@...`) by jinak spolkla i nazev
	 * parametru.
	 *
	 * Pismena jako Unicode tridy, ne A-Z: adresa s diakritikou (RFC 6531, IDN
	 * domena) by se jinak zamaskovala jen od posledniho znaku s hackem, nebo
	 * vubec. Domena nejvyssi urovne muze byt i v punycode (`xn--p1ai`).
	 */
	private const string EMAIL_PATTERN = '/[\p{L}\p{M}\p{N}._%+*\-]+@((?:[\p{L}\p{N}](?:[\p{L}\p{M}\p{N}\-]{0,61}[\p{L}\p{M}\p{N}])?\.)+(?:\p{L}{2,63}|xn--[a-z0-9\-]{1,59}))(?![\p{L}\p{M}\p{N}])/u';

	/**
	 * Telefon v textu jen v mezinarodnim tvaru s `+`. Cislo bez predvolby se
	 * v textu neda odlisit od cisla objednavky nebo casove znacky - to pokryva
	 * jen maskovani podle klice.
	 *
	 * Horni mez dava delka vzoru (22 znaku za `+`), ne E.164: cislo s linkou
	 * (`+420 777 123 456 1234`) ma cislic vic nez 15 a je to porad telefon.
	 */
	private const string PHONE_PATTERN = '/(?<![\w+*])\+\d[\d \-().]{6,20}\d(?!\d)/';

	/**
	 * IBAN v textu: kompaktni i po ctvericich. Jen velkymi pismeny - mala
	 * pismena maji i hexadecimalni hashe a kazdy 97. by prosel kontrolou.
	 * Kandidat je hladovy (muze spolknout slovo za IBANem), proto se v
	 * maskIbansIn() zkracuje po mezerach, dokud neprojde kontrolou.
	 */
	private const string IBAN_PATTERN = '/\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b/';

	/** posledni slovo klice, se kterym klic nese identifikator, ne osobni udaj */
	private const array ID_SUFFIXES = ['id', 'ids'];

	/** cislice, od kterych je hodnota pod klicem telefonu nebo uctu povazovana za cislo */
	private const int PERSONAL_NUMBER_MIN_DIGITS = 6;

	/** @var list<string> tajemstvi registrovana za behu pozadavku */
	private array $hiddenValues = [];

	/** @var (callable(string, int, string): void)|null */
	private $cardNumberListener = null;

	/**
	 * @param list<string> $sensitiveKeys nazvy klicu, jejichz hodnota se maskuje
	 * @param list<string> $sensitivePatterns regularni vyrazy pro nazvy klicu
	 *        (escape hatch, kdyz porovnani podle slov nestaci)
	 * @param list<string> $droppedHeaders hlavicky vynechane z logu uplne
	 * @param bool $maskCardNumbers hledat v hodnotach cisla karet (regex + Luhn)
	 * @param bool $maskPersonalData zkracovat osobni udaje (e-mail, telefon, IBAN,
	 *        cislo uctu) podle klice i v textu
	 * @param array<string, list<string>> $personalDataKeys klice osobnich udaju
	 *        podle druhu (hodnota PersonalDataType => nazvy klicu)
	 */
	public function __construct(
		private array $sensitiveKeys = self::DEFAULT_SENSITIVE_KEYS,
		private array $sensitivePatterns = [],
		private array $droppedHeaders = self::DEFAULT_DROPPED_HEADERS,
		private bool $maskCardNumbers = true,
		private bool $maskPersonalData = false,
		private array $personalDataKeys = self::DEFAULT_PERSONAL_DATA_KEYS,
	) {
		// preklep v druhu (konfigurace v neonu) at spadne hned, ne az pri prvnim zapisu logu
		foreach (array_keys($this->personalDataKeys) as $type) {
			PersonalDataType::from($type);
		}
	}

	/** Prida dalsi citlive klice k vychozim. */
	public function addSensitiveKeys(string ...$keys): static
	{
		foreach ($keys as $key) {
			$this->sensitiveKeys[] = $key;
		}

		return $this;
	}

	/**
	 * Prida klice nesouci osobni udaj daneho druhu, napr. kontakt, pod kterym
	 * chodi e-mail i telefon:
	 *
	 *   $sanitizer->addPersonalDataKeys(PersonalDataType::Phone, 'contact');
	 */
	public function addPersonalDataKeys(PersonalDataType $type, string ...$keys): static
	{
		foreach ($keys as $key) {
			$this->personalDataKeys[$type->value][] = $key;
		}

		return $this;
	}

	/**
	 * Kopie, ktera zkracuje osobni udaje. Withrem ze stejneho duvodu jako
	 * withoutCardNumberMasking(): sdilena sluzba se nesmi prepnout vsem.
	 */
	public function withPersonalDataMasking(): self
	{
		$clone = clone $this;
		$clone->maskPersonalData = true;

		return $clone;
	}

	/** Druh osobniho udaje, ktery klic nese, nebo null. */
	public function personalDataType(string $key): ?PersonalDataType
	{
		// `phone_id`, `bankAccountId`, `email_ids` jsou odkazy na zaznam, ktere
		// jsou potreba k ladeni, ne udaj sam - podretezcova shoda by je zkratila
		$words = self::words($key);
		if (in_array(end($words), self::ID_SUFFIXES, true)) {
			return null;
		}

		foreach ($this->personalDataKeys as $type => $keys) {
			if (self::matchesKey($key, $keys)) {
				return PersonalDataType::from($type);
			}
		}

		return null;
	}

	/**
	 * Zaregistruje konkretni tajemstvi, ktere se zamaskuje, KDEKOLIV se objevi
	 * - i v hodnote nesouvisejiciho klice nebo uprostred textu.
	 *
	 * Pro hodnoty, ktere vznikaji za behu a nemaji stabilni nazev klice:
	 *
	 *   $token = $this->tokenService->create(...);
	 *   $sanitizer->hideValue($token);
	 *   $this->sendJsonResponse(['token' => $token]);
	 */
	public function hideValue(?string $secret): static
	{
		// kratke hodnoty by zamaskovaly pul logu
		if ($secret !== null && mb_strlen($secret) >= 8) {
			$this->hiddenValues[] = $secret;
		}

		return $this;
	}

	/**
	 * Zavola se, kdyz zamaskovane cislo odpovida prefixu nekterého karetniho
	 * schematu - tedy kdyz je hodne pravdepodobne, ze slo o skutecny PAN.
	 *
	 * Existuje proto, aby se nemaskovalo POTICHU: PAN v logu znamena rozbitou
	 * integraci vys a nekdo se to musi dozvedet, jinak zustane databaze cista
	 * a pokladna posila PAN dal i jinam.
	 *
	 * Listener dostane NAZEV SCHEMATU A DELKU, nikdy hodnotu - jinak by
	 * varovani bylo dalsim mistem, kde PAN unikne.
	 *
	 * Tretim argumentem je cesta ke klici, pod kterym cislo lezelo
	 * (`products[12].ean`, u holeho retezce prazdna). Bez ni je upozorneni
	 * neakcni: hodnota v nem schvalne neni a v zamaskovanem logu se nalez
	 * hleda naslepo. Listener se dvema parametry funguje dal - PHP prebyvajici
	 * argument uzivatelske funkci tise zahodi.
	 *
	 * @param callable(string, int, string): void $listener
	 */
	public function onCardNumberDetected(callable $listener): static
	{
		$this->cardNumberListener = $listener;

		return $this;
	}

	/** Rozpozna karetni schema podle prefixu a delky; null = zadne neznamé. */
	public static function detectCardScheme(string $digits): ?string
	{
		foreach (self::CARD_SCHEMES as $scheme => $pattern) {
			if (preg_match($pattern, $digits) === 1) {
				return $scheme;
			}
		}

		return null;
	}

	/**
	 * Kopie bez maskovani cisel karet.
	 *
	 * Withrem, ne setterem: sanitizer se registruje jako sdilena sluzba, takze
	 * vypnuti na miste by ho vyplo i vsem ostatnim volajicim.
	 *
	 * Ma to smysl u dat, kde karetni cisla z podstaty nejsou a maskovani by
	 * naopak nici uzitecny obsah - napr. podpisove kody v EET XML jsou
	 * skupiny cislic oddelene pomlckami a Luhnem projde kazda desata.
	 */
	public function withoutCardNumberMasking(): self
	{
		$clone = clone $this;
		$clone->maskCardNumbers = false;

		return $clone;
	}

	/**
	 * Kopie, ktera cisla karet dal maskuje, ale neupozornuje na ne.
	 *
	 * Upozorneni znamena "rozbita integrace vys" a dava smysl jen u dat, ktera
	 * slozil nekdo jiny - request od klienta, odpoved ciziho systemu. U
	 * vlastniho vystupu (odpoved nasi API, request, ktery posilame jinam) by
	 * PAN mohl byt jen tak, ze predtim prisel nekterym vstupem, a ten uz se
	 * kontroloval - zbyvaji duplicity a plane poplachy z nahodnych cisel
	 * s platnym Luhnem (EAN, identifikatory karet).
	 *
	 * Kopie prevezme tajemstvi z hideValue() registrovana DO TE CHVILE, pozdejsi
	 * uz ne - vytvarej ji az tesne pred pouzitim.
	 */
	public function withoutCardNumberAlert(): self
	{
		$clone = clone $this;
		$clone->cardNumberListener = null;

		return $clone;
	}

	/**
	 * Ocisti libovolnou strukturu - skalar, pole i vnorene pole.
	 *
	 * Klice zustavaji, meni se jen hodnoty: v logu ma zustat videt, ZE pole
	 * prislo, jen ne s cim.
	 */
	public function sanitize(mixed $data): mixed
	{
		return $this->sanitizeAt($data, '');
	}

	/** @param string $path cesta k $data v puvodni strukture - jen pro upozorneni */
	private function sanitizeAt(mixed $data, string $path): mixed
	{
		if (is_array($data)) {
			$output = [];
			foreach ($data as $key => $value) {
				// i KLIC musi byt ulozitelny: nevalidni UTF-8 v nazvu pole
				// (utocny request posila i takove) rozbije json_encode uplne
				// stejne jako v hodnote a log by se neulozil vubec
				$cleanKey = is_string($key) ? self::sanitizeKey($key) : $key;
				$childPath = self::childPath($path, $cleanKey);

				// prazdna hodnota se nemaskuje: skryt neni co a v logu je rozdil
				// mezi "pole bylo prazdne" a "pole melo hodnotu" diagnosticky
				if (!is_string($cleanKey) || self::isEmptyValue($value)) {
					$output[$cleanKey] = $this->sanitizeAt($value, $childPath);
					continue;
				}

				if (self::matchesKey($cleanKey, self::CARD_NUMBER_KEYS)) {
					$output[$cleanKey] = $this->sanitizeCardNumberValue($value, $childPath);
					continue;
				}

				if ($this->isSensitiveKey($cleanKey)) {
					$output[$cleanKey] = self::MASK;
					continue;
				}

				if ($this->maskPersonalData
					&& (is_string($value) || is_int($value))
					&& ($type = $this->personalDataType($cleanKey)) !== null
				) {
					$masked = self::maskPersonalValue($type, $this->sanitizeAt((string) $value, $childPath));
					$output[$cleanKey] = is_int($value) && $masked === (string) $value ? $value : $masked;
					continue;
				}

				$output[$cleanKey] = $this->sanitizeAt($value, $childPath);
			}

			return $output;
		}

		if ($data instanceof \stdClass) {
			return $this->sanitizeAt((array) $data, $path);
		}

		if (is_string($data)) {
			return $this->sanitizeString($data, $path);
		}

		return $data;
	}

	/**
	 * Ocisti JSON a vrati zpatky JSON. Kdyz vstup neni platny JSON, ocisti se
	 * jako holy text - takze surove telo requestu jde poslat sem tak, jak je.
	 */
	public function sanitizeJson(?string $json): ?string
	{
		if ($json === null || $json === '') {
			return $json;
		}

		if (!json_validate($json)) {
			return $this->sanitizeString($json);
		}

		$sanitized = $this->sanitize(json_decode($json, associative: true));

		return json_encode($sanitized, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
	}

	/**
	 * Ocisti HTTP hlavicky: nositele pristupu vyhodi uplne, ostatni ocisti
	 * jako hodnoty.
	 *
	 * @param array<string, mixed> $headers
	 * @return array<string, mixed>
	 */
	public function sanitizeHeaders(array $headers): array
	{
		$output = [];
		foreach ($headers as $name => $value) {
			if (in_array(mb_strtolower((string) $name), $this->droppedHeaders, true)) {
				continue;
			}

			$output[$name] = $this->isSensitiveKey((string) $name)
				? self::MASK
				: $this->sanitizeAt($value, (string) $name);
		}

		return $output;
	}

	/**
	 * Je nazev klice citlivy?
	 *
	 * Nazev se rozpadne na slova (camelCase i snake_case), pak:
	 *  - termin od SUBSTRING_THRESHOLD znaku se hleda jako podretezec
	 *    ('password' zabere i na 'passwordConfirm', 'token' na 'accessToken')
	 *  - kratsi termin musi trefit CELE SLOVO ('pin' zabere na 'card_pin',
	 *    ale ne na 'shippingAddress' - to je past ciste podretezcove shody)
	 */
	public function isSensitiveKey(string $key): bool
	{
		return self::matchesKey($key, $this->sensitiveKeys) || $this->matchesPattern($key);
	}

	/**
	 * Hodnota pod klicem, ktery nese cislo karty: zkrati se na poslednich ctyr
	 * cislic. Kdyz je maskovani karet vypnute, nesmi projit vubec.
	 */
	private function sanitizeCardNumberValue(mixed $value, string $path): mixed
	{
		if (!$this->maskCardNumbers) {
			return self::MASK;
		}

		$sanitized = $this->sanitizeAt($value, $path);

		// zachytna sit: cislo, ktere neproslo Luhnem (preklep v testovacich
		// datech, jiny format), pod vyslovne karetnim klicem projit nesmi
		if (is_string($sanitized) && preg_match('/\d{13,19}/', $sanitized) === 1) {
			return self::MASK;
		}

		return $sanitized;
	}

	/** @param list<string> $terms */
	private static function matchesKey(string $key, array $terms): bool
	{
		$words = self::words($key);
		$joined = implode('', $words);

		foreach ($terms as $sensitiveKey) {
			$termWords = self::words($sensitiveKey);
			$term = implode('', $termWords);

			if ($term === '') {
				continue;
			}

			if (mb_strlen($term) >= self::SUBSTRING_THRESHOLD) {
				if (str_contains($joined, $term)) {
					return true;
				}
			} elseif (in_array($term, $words, true)) {
				return true;
			}
		}

		return false;
	}

	private function matchesPattern(string $key): bool
	{
		foreach ($this->sensitivePatterns as $pattern) {
			if (preg_match($pattern, $key) === 1) {
				return true;
			}
		}

		return false;
	}

	private function sanitizeString(string $value, string $path = ''): string
	{
		foreach ($this->hiddenValues as $secret) {
			$value = str_replace($secret, self::MASK, $value);
		}

		// neplatne UTF-8 (typicky z utocnych requestu) by rozbilo json_encode
		// pri zapisu logu, takze se prevede jeste pred ulozenim
		if (!mb_check_encoding($value, 'UTF-8')) {
			$value = mb_convert_encoding($value, 'UTF-8', 'UTF-8');
		}

		$value = self::removeControlCharacters($value);

		if (strlen($value) >= self::BASE64_HASH_THRESHOLD) {
			if (self::isBase64Block($value)) {
				return 'md5:' . md5($value);
			}

			// data URI: media typ zustava, v logu je videt, ze slo o obrazek
			// nebo prilohu; maskovanim karet projde, nazev posila klient
			if (preg_match(self::DATA_URI_PREFIX_PATTERN, $value, $matches) === 1
				&& self::isBase64Block(substr($value, strlen($matches[0])))
			) {
				$prefix = $this->maskCardNumbers ? $this->maskCardNumbersIn($matches[0], $path) : $matches[0];

				return $prefix . 'md5:' . md5($value);
			}
		}

		// SVG je kresba, v logu nema diagnostickou hodnotu a jen ho nafukuje.
		// Hlavne ale souradnice oddelene mezerami a minusy ("310 239 -211 23
		// 127") splynou v kandidata na PAN stejne jako oddelovaci zapis karty
		// a kazdy desaty projde Luhnem - plan s desitkami objektu tak vyvola
		// plany poplach skoro pokazde a zamaskovane SVG je navic rozbite.
		// Hash PAN neprozradi, takze se uvnitr hledat nemusi.
		if (self::isSvgDocument($value)) {
			return 'md5:' . md5($value);
		}

		// pred kartami: IBAN po ctvericich jinak obsahuje kandidata na PAN
		// ("0000 1920 0014 5399") a kazdy desaty by vyvolal plany poplach
		if ($this->maskPersonalData) {
			$value = self::maskPersonalDataIn($value);
		}

		if ($this->maskCardNumbers) {
			$value = $this->maskCardNumbersIn($value, $path);
		}

		return $value;
	}

	/**
	 * Osobni udaje rozpoznatelne podle obsahu: e-mail, IBAN (s kontrolnim
	 * souctem) a telefon v mezinarodnim tvaru. Cislo uctu ani telefon bez
	 * predvolby se z textu spolehlive poznat nedaji, ty pokryva klic.
	 */
	private static function maskPersonalDataIn(string $value): string
	{
		if (str_contains($value, '@')) {
			$value = preg_replace(self::EMAIL_PATTERN, self::MASK . '@$1', $value) ?? $value;
		}

		$value = self::maskIbansIn($value);

		if (str_contains($value, '+')) {
			$value = preg_replace_callback(
				self::PHONE_PATTERN,
				static function (array $match): string {
					$digits = strlen(preg_replace('/\D/', '', $match[0]) ?? '');

					return $digits >= 8 ? self::maskDigits($match[0], 3, 0) : $match[0];
				},
				$value,
			) ?? $value;
		}

		return $value;
	}

	private static function maskIbansIn(string $value): string
	{
		return preg_replace_callback(
			self::IBAN_PATTERN,
			static function (array $match): string {
				$candidate = $match[0];

				// hladovy kandidat mohl spolknout i slovo za IBANem - zkracuje se
				// po mezerach, ne po znacich: kazda dalsi zkouska je dalsi 1:97
				// sance, ze kontrolou projde nahodny token
				$iban = $candidate;
				while (!self::isIbanValid(str_replace(' ', '', $iban))) {
					$space = strrpos($iban, ' ');
					if ($space === false) {
						return $candidate;
					}
					$iban = substr($iban, 0, $space);
				}

				return self::maskIban($iban) . substr($candidate, strlen($iban));
			},
			$value,
		) ?? $value;
	}

	/**
	 * Zkrati hodnotu pod klicem s osobnim udajem tak, aby v logu zustalo, co je
	 * potreba k diagnostice:
	 *
	 *  - e-mail: `***@example.com` - domena ukaze preklep (gmial.com) nebo
	 *    firemni adresu, lokalni cast je to, co identifikuje cloveka
	 *  - telefon: `+*********456` - posledni tri cislice staci k overeni
	 *    s klientem, `+` a oddelovace ukazi format
	 *  - IBAN: `CZ** **** **** **** **** 5399` - zeme a posledni ctyri
	 *  - cislo uctu: `******5399/0800` - posledni ctyri a kod banky
	 *
	 * Hodnota, ktera tak nevypada (e-mail bez `@`, datum ve `phone_verified_at`,
	 * kratke cislo), zustava - je to priznak nebo cas, ne kontakt.
	 */
	private static function maskPersonalValue(PersonalDataType $type, string $value): string
	{
		if (preg_match('/^\d{4}-\d{2}-\d{2}([T ]\d{2}:\d{2}(:\d{2}(\.\d+)?)?)?(Z|[+\-]\d{2}:?\d{2})?$/', $value) === 1) {
			return $value;
		}

		return match ($type) {
			PersonalDataType::Email => ($at = strrpos($value, '@')) === false
				? $value
				: self::MASK . substr($value, $at),
			PersonalDataType::Phone => self::maskDigits($value, 3, self::PERSONAL_NUMBER_MIN_DIGITS),
			PersonalDataType::Iban => preg_match('/^[A-Z]{2}\d{2}[A-Z0-9 ]{11,40}$/i', trim($value)) === 1
				? self::maskIban($value)
				: self::maskAccountNumber($value),
			PersonalDataType::AccountNumber => self::maskAccountNumber($value),
		};
	}

	/** `CZ65 0800 ... 5399` -> `CZ** **** ... 5399`: zeme a posledni ctyri znaky. */
	private static function maskIban(string $iban): string
	{
		$total = preg_match_all('/[A-Za-z0-9*]/', $iban);
		$position = 0;

		return preg_replace_callback(
			'/[A-Za-z0-9*]/',
			static function (array $match) use (&$position, $total): string {
				$position++;

				return $position <= 2 || $position > $total - 4 ? $match[0] : '*';
			},
			$iban,
		) ?? self::MASK;
	}

	/** `19-2000145399/0800` -> `**-******5399/0800`: kod banky zustava, identifikuje banku, ne cloveka. */
	private static function maskAccountNumber(string $value): string
	{
		if (preg_match('~^(.*?)(/\s*\d{4})\s*$~', $value, $matches) === 1) {
			return self::maskDigits($matches[1], 4, 0) . $matches[2];
		}

		return self::maskDigits($value, 4, self::PERSONAL_NUMBER_MIN_DIGITS);
	}

	/**
	 * Nahradi cislice hvezdickou krome poslednich $keep. Posledni cislice se
	 * ukazi jen tehdy, kdyz jich zustane zamaskovano aspon stejne - jinak by
	 * z kratkeho cisla zbyla vetsina. Hodnota s mene nez $minDigits ciframi
	 * se nemeni.
	 *
	 * Uz zamaskovane pozice (`*`) se pocitaji jako cislice, takze opakovane
	 * maskovani nic dalsiho neschova: `******5399` zustane, jak je.
	 */
	private static function maskDigits(string $value, int $keep, int $minDigits): string
	{
		$total = preg_match_all('/[\d*]/', $value);
		if (preg_match('/\d/', $value) !== 1 || $total < $minDigits) {
			return $value;
		}

		$visible = $total >= 2 * $keep ? $keep : 0;
		$position = 0;

		return preg_replace_callback(
			'/[\d*]/',
			static function (array $match) use (&$position, $total, $visible): string {
				return ++$position > $total - $visible ? $match[0] : '*';
			},
			$value,
		) ?? self::MASK;
	}

	/** ISO 13616: prvni ctyri znaky na konec, pismena na cisla, zbytek po deleni 97 je 1. */
	private static function isIbanValid(string $iban): bool
	{
		if (preg_match('/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/', $iban) !== 1) {
			return false;
		}

		$remainder = 0;
		foreach (str_split(substr($iban, 4) . substr($iban, 0, 4)) as $char) {
			$number = ctype_digit($char) ? $char : (string) (ord($char) - 55);
			foreach (str_split($number) as $digit) {
				$remainder = ($remainder * 10 + (int) $digit) % 97;
			}
		}

		return $remainder === 1;
	}

	/**
	 * Nahradi cisla karet za '******' + poslednich ctyr cislic. Kandidat musi
	 * projit Luhnovou kontrolou, aby se nemaskovala kazda delsi cislice
	 * (objednavky, EAN, IC).
	 */
	private function maskCardNumbersIn(string $value, string $path): string
	{
		/** @var list<array{int, int}>|null $uuidRanges pocita se az pri prvnim kandidatovi */
		$uuidRanges = null;
		$output = '';
		$cursor = 0;

		while (preg_match(self::CARD_CANDIDATE_PATTERN, $value, $matches, PREG_OFFSET_CAPTURE, $cursor) === 1) {
			[$candidate, $offset] = $matches[0];
			$masked = $this->maskCardNumberCandidate($candidate, $offset, $value, $uuidRanges, $path);

			if ($masked !== null) {
				$output .= substr($value, $cursor, $offset - $cursor) . $masked;
				$cursor = $offset + strlen($candidate);
				continue;
			}

			// Zamitnuty kandidat se NEpreskakuje cely, posouvame se o znak.
			// Kandidat je hladovy a oddelovace bere jako soucast cisla, takze
			// zacne v necem jinem a skonci uprostred skutecneho PANu za nim
			// ("...ad8d71 4111111111111111" -> "71 4111111111111111",
			// 18 cislic, Luhn neprojde). Preskocenim cele shody by PAN zustal
			// v logu nezamaskovany. Dalsi hledani zacne az za prvni cislici -
			// diky (?<!\d) se stejne chyti az dalsi samostatne cislo.
			$output .= substr($value, $cursor, $offset - $cursor + 1);
			$cursor = $offset + 1;
		}

		return $output . substr($value, $cursor);
	}

	/**
	 * Zamaskovana podoba kandidata, nebo null, kdyz o cislo karty nejde.
	 *
	 * @param list<array{int, int}>|null $uuidRanges cache pozic UUID v $subject
	 * @param string $path cesta ke klici pro upozorneni
	 */
	private function maskCardNumberCandidate(string $candidate, int $offset, string $subject, ?array &$uuidRanges, string $path): ?string
	{
		$digits = preg_replace('/\D/', '', $candidate) ?? '';
		$length = strlen($digits);

		if ($length < 13 || $length > 19 || !self::isLuhnValid($digits)) {
			return null;
		}

		// Luhnem projde nahodou kazde desate cislo, takze samotny Luhn
		// nestaci: casova znacka typu 20250909095540 ma 14 cislic a v
		// desetine pripadu by se zamaskovala. Zadne schema karet
		// nezacina 19xx ani 20xx, takze vylouceni casovych znacek
		// realne karty neminie.
		if (self::looksLikeTimestamp($digits)) {
			return null;
		}

		// UUID je hex s pomlckami, takze jeho cislice splynou v kandidata
		// stejne jako oddelovaci zapis PANu - a kazdy desaty projde Luhnem.
		// Napr. d5018957-3288-49bb-... da 5018957328849: 13 cislic, platny
		// Luhn, prefix 5018 = Maestro. Identifikator tak skonci zamaskovany
		// a zaznam nedohledatelny, jeste k tomu s planym poplachem
		// o nemaskovanem PANu. Skutecny PAN uvnitr UUID nikdy nelezi.
		$uuidRanges ??= self::uuidRanges($subject);
		foreach ($uuidRanges as [$start, $end]) {
			// jen kandidat CELY uvnitr UUID; ten, ktery z nej vybiha,
			// uz muze nest cislo zapsane za identifikatorem
			if ($offset >= $start && $offset + strlen($candidate) <= $end) {
				return null;
			}
		}

		// prefix schematu = vysoka jistota, ze to je skutecny PAN;
		// tehdy ma smysl upozornit, ze je rozbita integrace vys
		if ($this->cardNumberListener !== null && ($scheme = self::detectCardScheme($digits)) !== null) {
			($this->cardNumberListener)($scheme, $length, $this->sanitizePath($path));
		}

		return str_repeat('*', $length - 4) . substr($digits, -4);
	}

	/** Cesta k potomkovi: `products[12].ean`. */
	private static function childPath(string $path, int|string $key): string
	{
		if (is_int($key)) {
			return $path . '[' . $key . ']';
		}

		return $path === '' ? $key : $path . '.' . $key;
	}

	/**
	 * Cesta, jak ji dostane listener.
	 *
	 * Nazvy klicu posila klient, takze klic sam muze byt cislo karty
	 * (`{"4111111111111111": 1}`) nebo registrovane tajemstvi - a cesta
	 * jde do upozorneni, tedy treba do e-mailu. Kazdy kandidat na PAN se
	 * proto nahradi bez ohledu na Luhn: u cesty jde o orientaci, ne
	 * o presnost. Cisti se az tady, ne pri skladani cesty - to bezi pro
	 * kazdy klic payloadu, upozorneni jen vyjimecne.
	 */
	private function sanitizePath(string $path): string
	{
		foreach ($this->hiddenValues as $secret) {
			$path = str_replace($secret, self::MASK, $path);
		}

		return preg_replace(self::CARD_CANDIDATE_PATTERN, self::MASK, $path) ?? self::MASK;
	}

	/**
	 * Pozice vsech UUID v retezci jako dvojice [zacatek, konec].
	 *
	 * @return list<array{int, int}>
	 */
	private static function uuidRanges(string $subject): array
	{
		if (!preg_match_all(self::UUID_PATTERN, $subject, $matches, PREG_OFFSET_CAPTURE)) {
			return [];
		}

		$ranges = [];
		foreach ($matches[0] as [$uuid, $offset]) {
			$ranges[] = [$offset, $offset + strlen($uuid)];
		}

		return $ranges;
	}

	/** YYYYMMDDHHMMSS(mmm) nebo unixovy cas v milisekundach */
	private static function looksLikeTimestamp(string $digits): bool
	{
		$length = strlen($digits);

		if ($length === 13) {
			// milisekundy od epochy pro roky ~2001-2033
			return $digits >= '1000000000000' && $digits <= '2000000000000';
		}

		if ($length === 14 || $length === 17) {
			[$year, $month, $day, $hour, $minute, $second] = [
				(int) substr($digits, 0, 4), (int) substr($digits, 4, 2), (int) substr($digits, 6, 2),
				(int) substr($digits, 8, 2), (int) substr($digits, 10, 2), (int) substr($digits, 12, 2),
			];

			return $year >= 1970 && $year <= 2099
				&& $month >= 1 && $month <= 12
				&& $day >= 1 && $day <= 31
				&& $hour <= 23 && $minute <= 59 && $second <= 59;
		}

		return false;
	}

	/**
	 * Nazev klice jen ocisti, aby byl ulozitelny - zadne maskovani ani
	 * hledani karet: to jsou operace nad obsahem, ne nad strukturou.
	 */
	private static function sanitizeKey(string $key): string
	{
		if (!mb_check_encoding($key, 'UTF-8')) {
			$key = mb_convert_encoding($key, 'UTF-8', 'UTF-8');
		}

		return self::removeControlCharacters($key);
	}

	private static function isEmptyValue(mixed $value): bool
	{
		return $value === null || $value === '' || $value === [];
	}

	private static function isLuhnValid(string $digits): bool
	{
		$sum = 0;
		$double = false;

		for ($i = strlen($digits) - 1; $i >= 0; $i--) {
			$digit = (int) $digits[$i];

			if ($double) {
				$digit *= 2;
				if ($digit > 9) {
					$digit -= 9;
				}
			}

			$sum += $digit;
			$double = !$double;
		}

		return $sum % 10 === 0;
	}

	/** @return list<string> */
	private static function words(string $key): array
	{
		$spaced = preg_replace('/(?<=[\p{Ll}\p{N}])(?=\p{Lu})/u', ' ', $key) ?? $key;
		$words = preg_split('/[^\p{L}\p{N}]+/u', mb_strtolower($spaced), -1, PREG_SPLIT_NO_EMPTY);

		return $words === false ? [] : $words;
	}

	private static function removeControlCharacters(string $input): string
	{
		return preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/u', '', $input) ?? $input;
	}

	private static function isSvgDocument(string $string): bool
	{
		// levny predfiltr - preg nad kazdou hodnotou payloadu by zbytecne zdrzoval
		if (!str_contains($string, '<svg') && !str_contains($string, '<SVG')) {
			return false;
		}

		return preg_match(self::SVG_DOCUMENT_PATTERN, $string) === 1;
	}

	/**
	 * Base64, i zalomene do radku (MIME po 76, PEM po 64 znacich).
	 *
	 * U zalomeneho se vyzaduje PRAVIDELNE zalomeni - vsechny radky stejne
	 * dlouhe, jen posledni kratsi - jinak by za base64 prosel i viceradkovy
	 * text, ktery nahodou nema mezery ani interpunkci.
	 */
	private static function isBase64Block(string $string): bool
	{
		if (!str_contains($string, "\n")) {
			return self::isBase64($string);
		}

		$lines = preg_split('/\r?\n/', rtrim($string, "\r\n")) ?: [];
		$last = array_pop($lines);
		$width = strlen($lines[0] ?? $last ?? '');

		if ($last === null || $last === '' || $width === 0 || $width % 4 !== 0 || strlen($last) > $width) {
			return false;
		}

		foreach ($lines as $line) {
			if (strlen($line) !== $width) {
				return false;
			}
		}

		return self::isBase64(implode('', $lines) . $last);
	}

	private static function isBase64(string $string): bool
	{
		$decoded = base64_decode($string, true);

		return $decoded !== false && base64_encode($decoded) === $string;
	}
}
