<?php

declare(strict_types=1);

namespace VersaORM\Tests\PostgreSQL;

use PHPUnit\Framework\TestCase as BaseTestCase;
use VersaORM\SQL\PdoConnection;
use VersaORM\VersaORM;

/**
 * `session_timezone` se aplica al abrir la conexión: crear el ORM no conecta.
 *
 * @group postgresql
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
                'driver' => $config['DB']['DB_DRIVER'] ?? 'postgresql',
                'database' => $config['DB']['DB_NAME'] ?? 'versaorm_test',
                'host' => $config['DB']['DB_HOST'] ?? 'localhost',
                'port' => (int) ($config['DB']['DB_PORT'] ?? 5432),
                'username' => $config['DB']['DB_USER'] ?? 'local',
                'password' => $config['DB']['DB_PASS'] ?? 'local',
            ],
        );
    }

    public function testCrearElOrmNoConecta(): void
    {
        // Puerto cerrado: si el constructor conectara, fallaría aquí
        $orm = self::orm(['port' => 1, 'session_timezone' => 'America/Santiago']);

        self::assertInstanceOf(VersaORM::class, $orm);
    }

    public function testLaZonaQuedaFijadaEnLaPrimeraConsulta(): void
    {
        PdoConnection::clearPool();
        $santiago = self::orm(['session_timezone' => 'America/Santiago']);
        $tokio = self::orm(['session_timezone' => 'Asia/Tokyo']);
        $sinZona = self::orm([]);

        self::assertSame('America/Santiago', $santiago->exec('SHOW TIME ZONE')[0]['TimeZone']);
        // Otra zona no reutiliza la conexión del pool de la primera
        self::assertSame('Asia/Tokyo', $tokio->exec('SHOW TIME ZONE')[0]['TimeZone']);
        self::assertNotSame('Asia/Tokyo', $sinZona->exec('SHOW TIME ZONE')[0]['TimeZone']);
    }
}
