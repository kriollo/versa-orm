<?php

declare(strict_types=1);

namespace VersaORM\Tests\Mysql;

use DateTimeImmutable;
use DateTimeZone;
use PHPUnit\Framework\TestCase as BaseTestCase;
use VersaORM\SQL\PdoConnection;
use VersaORM\VersaORM;

/**
 * `session_timezone` se aplica al abrir la conexión, como desfase (+HH:MM): MySQL no conoce los
 * nombres de zona sin las tablas de zonas horarias cargadas.
 *
 * @group mysql
 */
class SessionTimezoneTest extends BaseTestCase
{
    private static function orm(array $extra): VersaORM
    {
        require_once __DIR__ . '/bootstrap.php';
        global $config;

        return new VersaORM(
            $extra
            + [
                'engine' => 'pdo',
                'driver' => $config['DB']['DB_DRIVER'] ?? 'mysql',
                'database' => $config['DB']['DB_NAME'] ?? 'versaorm_test',
                'host' => $config['DB']['DB_HOST'] ?? 'localhost',
                'port' => (int) ($config['DB']['DB_PORT'] ?? 3306),
                'username' => $config['DB']['DB_USER'] ?? 'local',
                'password' => $config['DB']['DB_PASS'] ?? 'local',
            ],
        );
    }

    public function testCrearElOrmNoConecta(): void
    {
        $orm = self::orm(['port' => 1, 'session_timezone' => 'America/Santiago']);

        self::assertInstanceOf(VersaORM::class, $orm);
    }

    public function testLaZonaQuedaFijadaEnLaPrimeraConsulta(): void
    {
        PdoConnection::clearPool();
        $offset = static fn(string $tz): string => (new DateTimeImmutable('now', new DateTimeZone($tz)))->format('P');

        $santiago = self::orm(['session_timezone' => 'America/Santiago']);
        $tokio = self::orm(['session_timezone' => 'Asia/Tokyo']);

        self::assertSame($offset('America/Santiago'), $santiago->exec('SELECT @@session.time_zone AS tz')[0]['tz']);
        self::assertSame($offset('Asia/Tokyo'), $tokio->exec('SELECT @@session.time_zone AS tz')[0]['tz']);
    }
}
