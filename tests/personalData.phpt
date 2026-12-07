<?php

declare(strict_types=1);

use ADT\LogSanitizer\PersonalDataType;
use ADT\LogSanitizer\SensitiveDataSanitizer;
use Tester\Assert;

require __DIR__ . '/bootstrap.php';

$off = new SensitiveDataSanitizer();
$s = new SensitiveDataSanitizer(maskPersonalData: true);

// --- vypnute ve vychozim stavu: projekty, ktere v logu hledaji podle e-mailu, o to neprijdou ---
Assert::same(
	['email' => 'jan.novak@example.com', 'note' => 'IBAN CZ6508000000192000145399'],
	$off->sanitize(['email' => 'jan.novak@example.com', 'note' => 'IBAN CZ6508000000192000145399']),
);

// --- odpoved se vsemi druhy, jak ji vraci profil uzivatele ---
Assert::same(
	[
		'id' => 15,
		'first_name' => 'Jan',
		'email' => '***@example.com',
		'phone_number' => '+*********456',
		'bank_account' => '******5399/0800',
		'iban' => 'CZ******************5399',
		'token' => SensitiveDataSanitizer::MASK,
	],
	$s->sanitize([
		'id' => 15,
		'first_name' => 'Jan',
		'email' => 'jan.novak@example.com',
		'phone_number' => '+420777123456',
		'bank_account' => '2000145399/0800',
		'iban' => 'CZ6508000000192000145399',
		'token' => 'abcdef123456',
	]),
);

// --- withPersonalDataMasking() je kopie, sdilena sluzba zustava ---
$copy = $off->withPersonalDataMasking();
Assert::same(['email' => '***@example.com'], $copy->sanitize(['email' => 'jan@example.com']));
Assert::same(['email' => 'jan@example.com'], $off->sanitize(['email' => 'jan@example.com']));

// --- klice: stejne porovnani jako u citlivych klicu ---
Assert::same(PersonalDataType::Email, $s->personalDataType('customerEmail'));
Assert::same(PersonalDataType::Email, $s->personalDataType('e_mail'));
Assert::same(PersonalDataType::Phone, $s->personalDataType('phoneNumber'));
Assert::same(PersonalDataType::Phone, $s->personalDataType('mobilePhone'));
Assert::same(PersonalDataType::Phone, $s->personalDataType('tel'));
Assert::same(PersonalDataType::Iban, $s->personalDataType('IBAN'));
Assert::same(PersonalDataType::AccountNumber, $s->personalDataType('bankAccountNumber'));
Assert::same(PersonalDataType::AccountNumber, $s->personalDataType('account_number'));
Assert::null($s->personalDataType('hotel'), '"tel" jen jako cele slovo');
Assert::null($s->personalDataType('account_partner_external_id'));
Assert::null($s->personalDataType('mailing_list'));

// --- identifikator zaznamu neni osobni udaj: k ladeni je potreba cely ---
Assert::null($s->personalDataType('phone_id'));
Assert::null($s->personalDataType('bankAccountId'));
Assert::null($s->personalDataType('EMAIL_IDS'));
Assert::same(
	['bank_account_id' => 12345678, 'phone_id' => '12345678', 'phoneIds' => [12345678]],
	$s->sanitize(['bank_account_id' => 12345678, 'phone_id' => '12345678', 'phoneIds' => [12345678]]),
);
Assert::same(PersonalDataType::Phone, $s->personalDataType('phone_idd'), 'jen cele posledni slovo');

// --- e-mail: zustava domena ---
Assert::same(['email' => '***@sub.example.co.uk'], $s->sanitize(['email' => 'a.b+tag@sub.example.co.uk']));
Assert::same(['email' => 'welcome'], $s->sanitize(['email' => 'welcome']), 'bez @ to neni adresa (sablona, priznak)');
Assert::same(['email_verified' => true], $s->sanitize(['email_verified' => true]));
Assert::same(['email_verified_at' => '2026-12-07 10:15:00'], $s->sanitize(['email_verified_at' => '2026-12-07 10:15:00']));

// --- telefon: posledni tri cislice, oddelovace zustavaji ---
Assert::same(['phone' => '*** *** 456'], $s->sanitize(['phone' => '777 123 456']));
Assert::same(['phone' => '+*** *** *** 456'], $s->sanitize(['phone' => '+420 777 123 456']));
Assert::same(['phone' => '******456'], $s->sanitize(['phone' => 777123456]), 'i cislo, ne jen retezec');
Assert::same(['phone_country_code' => '+420'], $s->sanitize(['phone_country_code' => '+420']), 'kratke cislo neni telefon');
Assert::same(['phone_verified_at' => '2026-12-07T10:15:00+01:00'], $s->sanitize(['phone_verified_at' => '2026-12-07T10:15:00+01:00']));
Assert::same(['phone_count' => 3], $s->sanitize(['phone_count' => 3]), 'cele cislo pod limitem zustava cislem');

// --- IBAN: zeme a posledni ctyri ---
Assert::same(['iban' => 'CZ** **** **** **** **** 5399'], $s->sanitize(['iban' => 'CZ65 0800 0000 1920 0014 5399']));
Assert::same(['iban' => 'cz******************5399'], $s->sanitize(['iban' => 'cz6508000000192000145399']), 'pod klicem i malymi pismeny');
Assert::same(['iban' => 'CZ******************5390'], $s->sanitize(['iban' => 'CZ6508000000192000145390']), 'pod klicem i s chybnym kontrolnim souctem');
Assert::same(['iban' => '******5399/0800'], $s->sanitize(['iban' => '2000145399/0800']), 'cislo uctu v poli pro IBAN');

// --- cislo uctu: posledni ctyri a kod banky ---
Assert::same(['account_number' => '**-******5399/0800'], $s->sanitize(['account_number' => '19-2000145399/0800']));
Assert::same(['account_number' => '***/0800'], $s->sanitize(['account_number' => '123/0800']), 'z kratkeho cisla nic');
Assert::same(['account_number' => '******5399'], $s->sanitize(['account_number' => '2000145399']));

// --- opakovane maskovani nic nerozbije ---
$once = $s->sanitize(['email' => 'jan@example.com', 'phone' => '+420777123456', 'iban' => 'CZ65 0800 0000 1920 0014 5399', 'bank_account' => '19-2000145399/0800']);
Assert::same($once, $s->sanitize($once));

// --- citlivy klic ma prednost: tajemstvi se nezkracuje ---
Assert::same(['email_token' => SensitiveDataSanitizer::MASK], $s->sanitize(['email_token' => 'abcdef123456']));

// --- vnorene hodnoty pod klicem osobniho udaje projdou obsahem ---
Assert::same(
	['emails' => ['***@example.com', '***@example.org']],
	$s->sanitize(['emails' => ['jan@example.com', 'eva@example.org']]),
);

// --- obsah: e-mail kdekoli v textu ---
Assert::same(
	'Uzivatel ***@example.com se neprihlasil (***@gmial.com?)',
	$s->sanitize('Uzivatel jan.novak@example.com se neprihlasil (jan@gmial.com?)'),
);
Assert::same(['search' => 'email=***@example.com&x=1'], $s->sanitize(['search' => 'email=jan@example.com&x=1']), 'nazev parametru zustava');
Assert::same('admin@localhost', $s->sanitize('admin@localhost'));

// --- obsah: e-mail s diakritikou (RFC 6531) a IDN domenou ---
Assert::same('Od ***@example.com.', $s->sanitize('Od jiří.novák@example.com.'));
Assert::same('Od ***@příklad.cz.', $s->sanitize('Od jan@příklad.cz.'));
Assert::same('***@пример.рф', $s->sanitize('иван@пример.рф'));
Assert::same('***@xn--e1afmkfd.xn--p1ai', $s->sanitize('ivan@xn--e1afmkfd.xn--p1ai'));
Assert::same(['email' => '***@příklad.cz'], $s->sanitize(['email' => 'jiří@příklad.cz']));
Assert::same(['email' => '***@příklad.cz'], $s->sanitize($s->sanitize(['email' => 'jiří@příklad.cz'])));

// --- obsah: IBAN s kontrolnim souctem, kompaktni i po ctvericich ---
Assert::same('Vratit na CZ******************5399.', $s->sanitize('Vratit na CZ6508000000192000145399.'));
Assert::same('IBAN CZ** **** **** **** **** 5399 ABCD', $s->sanitize('IBAN CZ65 0800 0000 1920 0014 5399 ABCD'), 'slovo za IBANem zustava');
Assert::same('DE** **** **** **** **30 00', $s->sanitize('DE89 3704 0044 0532 0130 00'));
Assert::same('CZ6508000000192000145390', $s->sanitize('CZ6508000000192000145390'), 'bez platneho kontrolniho souctu v textu ne');
Assert::same('ab12cdef0123456789abcdef', $s->sanitize('ab12cdef0123456789abcdef'), 'mala pismena (hash) ne');

// --- obsah: telefon jen s mezinarodni predvolbou ---
Assert::same('Volal +*** *** *** 456 vcera', $s->sanitize('Volal +420 777 123 456 vcera'));
Assert::same('{"to":"+*********456"}', $s->sanitizeJson('{"to":"+420777123456"}'));
Assert::same('Volal +*** *** *** *** *234 vcera', $s->sanitize('Volal +420 777 123 456 1234 vcera'), 'cislo s linkou ma vic cislic nez E.164');
Assert::same('+*****************890', $s->sanitize('+12345678901234567890'));
Assert::same('+12345678901234567890123', $s->sanitize('+12345678901234567890123'), 'delsi souvisla rada cislic neni telefon');
Assert::same('Objednavka 777123456', $s->sanitize('Objednavka 777123456'), 'bez predvolby se od cisla objednavky neda odlisit');
Assert::same('2026-12-07T10:15:00+01:00', $s->sanitize('2026-12-07T10:15:00+01:00'), 'casove pasmo neni telefon');
Assert::same('1+2345678901', $s->sanitize('1+2345678901'), 'plus uprostred vyrazu neni predvolba');

// --- IBAN po ctvericich uz nevyvola poplach o karte ---
$alerts = [];
$withListener = (new SensitiveDataSanitizer(maskPersonalData: true))
	->onCardNumberDetected(function (string $scheme) use (&$alerts): void {
		$alerts[] = $scheme;
	});
Assert::same('CZ** **** **** **** **** 5399', $withListener->sanitize('CZ65 0800 0000 1920 0014 5399'));
Assert::same([], $alerts);

// --- karty se maskuji dal ---
Assert::same(['note' => '************1111'], $s->sanitize(['note' => '4111111111111111']));

// --- vlastni klice ---
$custom = (new SensitiveDataSanitizer(maskPersonalData: true))->addPersonalDataKeys(PersonalDataType::Phone, 'contact');
Assert::same(['contact' => '******456'], $custom->sanitize(['contact' => '777123456']));
Assert::same(['contact' => '777123456'], $s->sanitize(['contact' => '777123456']));

$onlyEmail = new SensitiveDataSanitizer(maskPersonalData: true, personalDataKeys: ['email' => ['email']]);
Assert::same(['email' => '***@example.com', 'phone' => '777123456'], $onlyEmail->sanitize(['email' => 'jan@example.com', 'phone' => '777123456']));

Assert::exception(
	fn() => new SensitiveDataSanitizer(personalDataKeys: ['telefon' => ['phone']]),
	ValueError::class,
);
