<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Support;

use RuntimeException;

final class JsonComments
{
    /** Bun text locks are JSON with comments and trailing commas, not executable JavaScript. */
    public static function strip(string $raw): string
    {
        $result = '';
        $quoted = false;
        $length = strlen($raw);
        for ($i = 0; $i < $length; $i++) {
            $char = $raw[$i];
            if ($quoted) {
                $result .= $char;
                if ($char === '\\' && $i + 1 < $length) {
                    $result .= $raw[++$i];
                } elseif ($char === '"') {
                    $quoted = false;
                }
            } elseif ($char === '"') {
                $quoted = true;
                $result .= $char;
            } elseif ($char === '/' && ($raw[$i + 1] ?? '') === '/') {
                while ($i < $length && $raw[$i] !== "\n") {
                    $i++;
                }
                $result .= "\n";
            } elseif ($char === '/' && ($raw[$i + 1] ?? '') === '*') {
                $end = strpos($raw, '*/', $i + 2);
                if ($end === false) {
                    throw new RuntimeException('Unterminated JSON comment.');
                }
                $i = $end + 1;
                $result .= ' ';
            } else {
                $result .= $char;
            }
        }

        $quoted = false;
        $length = strlen($result);
        for ($i = 0; $i < $length; $i++) {
            if ($quoted && $result[$i] === '\\') {
                $i++;
            } elseif ($result[$i] === '"') {
                $quoted = !$quoted;
            } elseif (!$quoted && $result[$i] === ',') {
                $next = $i + 1;
                while ($next < $length && ctype_space($result[$next])) {
                    $next++;
                }
                if (in_array($result[$next] ?? '', [']', '}'], true)) {
                    $result[$i] = ' ';
                }
            }
        }

        return $result;
    }

}
