<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Enums;

enum FailureThreshold: string
{
    case Low = 'low';
    case Medium = 'medium';
    case High = 'high';
    case Critical = 'critical';
    case Never = 'never';
}
