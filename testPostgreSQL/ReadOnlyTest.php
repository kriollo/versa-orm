<?php

declare(strict_types=1);

namespace VersaORM\Tests\PostgreSQL;

use Throwable;

/**
 * @group postgresql
 */
final class ReadOnlyTest extends TestCase
{
    public function testLeeDentroDeLaTransaccionDeSoloLectura(): void
    {
        $antes = (int) self::$orm->table('users')->count();

        self::assertSame($antes, self::$orm->readOnly(static fn($orm): int => (int) $orm->table('users')->count()));
    }

    public function testRechazaEscriturasAunqueVenganDentroDeUnaConsulta(): void
    {
        $antes = (int) self::$orm->table('users')->count();
        foreach ([
            "INSERT INTO users (name, email) VALUES ('X', 'x@example.com')",
            // Una CTE que escribe parece un SELECT
            "WITH borrados AS (DELETE FROM users RETURNING id) SELECT COUNT(*) FROM borrados",
        ] as $sql) {
            try {
                self::$orm->readOnly(static fn($orm): mixed => $orm->exec($sql));
                self::fail("Debió rechazar: {$sql}");
            } catch (Throwable $e) {
                self::assertStringContainsString('25006', $e->getMessage(), 'SQLSTATE de transacción de solo lectura');
            }
        }

        self::assertSame($antes, (int) self::$orm->table('users')->count());
        // La conexión queda normal después
        self::$orm->exec("INSERT INTO users (name, email) VALUES ('Y', 'y@example.com')");
        self::assertSame($antes + 1, (int) self::$orm->table('users')->count());
    }
}
