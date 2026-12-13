<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Enums;

enum DependencyScope: string
{
    case Production = 'production';
    case All = 'all';
}
