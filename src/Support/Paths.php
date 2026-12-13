<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Support;

use Symfony\Component\Finder\SplFileInfo;

/** @internal Use the logical source path for fingerprints, the physical path for file identity. */
final class Paths
{
    public static function source(SplFileInfo $file): string
    {
        return self::normalize($file->getRelativePathname());
    }

    public static function normalize(string $path): string
    {
        return str_replace('\\', '/', $path);
    }

    public static function absolute(string $path): bool
    {
        $path = self::normalize($path);
        return str_starts_with($path, '/') || preg_match('~^[a-z]:/~i', $path) === 1;
    }

    public static function application(string $path): string
    {
        return self::absolute($path) ? $path : base_path($path);
    }

    public static function relative(string $path): string
    {
        $path = realpath($path) ?: $path;
        $root = rtrim(realpath(base_path()) ?: base_path(), DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR;

        return str_starts_with($path, $root) ? self::normalize(substr($path, strlen($root))) : $path;
    }
}
