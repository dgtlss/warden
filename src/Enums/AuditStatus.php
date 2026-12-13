<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Enums;

enum AuditStatus: string
{
    case Completed = 'completed';
    case Failed = 'failed';
}
