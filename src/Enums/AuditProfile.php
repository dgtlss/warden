<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Enums;

enum AuditProfile: string
{
    case Ci = 'ci';
    case Production = 'production';
    case Local = 'local';
}
