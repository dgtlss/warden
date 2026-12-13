<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Enums;

enum ReportFormat: string
{
    case Console = 'console';
    case Json = 'json';
    case JsonV21 = 'json-v2.1';
    case Github = 'github';
    case Gitlab = 'gitlab';
    case Sarif = 'sarif';
    case Junit = 'junit';
    case Markdown = 'markdown';
    case Html = 'html';
}
