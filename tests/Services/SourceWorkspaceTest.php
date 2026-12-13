<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Tests\Services;

use Dgtlss\Warden\Services\Source\SourceWorkspace;
use PhpParser\Node\Stmt\Nop;
use PhpParser\Parser;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Finder\SplFileInfo;

final class SourceWorkspaceTest extends TestCase
{
    public function testSecretSourceAndAuthorizationPassesReuseOnlyAnUnchangedFile(): void
    {
        $parser = $this->createMock(Parser::class);
        $parser->expects(self::exactly(2))->method('parse')->willReturnOnConsecutiveCalls([new Nop()], [new Nop()]);
        $workspace = new SourceWorkspace(retain: true);
        $path = 'app/Example.php';
        $workspace->expectPhpAnalysis([new SplFileInfo($path, 'app', $path)]);
        $first = $workspace->parse($parser, $path, '<?php');
        self::assertSame($first, $workspace->parseForSource($parser, $path, '<?php'));
        self::assertSame($first, $workspace->parse($parser, $path, '<?php', last: true));
        self::assertNotSame($first, $workspace->parse($parser, $path, '<?php'));
    }

    public function testSourceOnlyScanReleasesTreesAndReparsesChangedContents(): void
    {
        $parser = $this->createMock(Parser::class);
        $parser->expects(self::exactly(3))->method('parse')->willReturn([]);
        $workspace = new SourceWorkspace();
        $path = 'app/Example.php';
        $workspace->expectPhpAnalysis([new SplFileInfo($path, 'app', $path)]);
        $workspace->parse($parser, $path, '<?php');
        $workspace->parseForSource($parser, $path, '<?php // updated');
        $workspace->parseForSource($parser, $path, '<?php // updated');
    }
}
