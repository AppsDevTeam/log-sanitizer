<?php

declare(strict_types=1);

namespace ADT\LogSanitizer;

/**
 * Druh osobniho udaje - urcuje, jak se hodnota zamaskuje, aby v logu zustalo
 * to, co je potreba k diagnostice (domena e-mailu, posledni cislice).
 */
enum PersonalDataType: string
{
	case Email = 'email';
	case Phone = 'phone';
	case Iban = 'iban';
	case AccountNumber = 'account_number';
}
