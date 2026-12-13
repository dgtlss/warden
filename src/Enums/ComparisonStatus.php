<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Enums;

enum ComparisonStatus: string
{
    case Completed = 'completed';
    case Failed = 'failed';
}
