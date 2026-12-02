<?php

declare(strict_types=1);

namespace VersaORM\Tests\SQLite\Schema;

use PHPUnit\Framework\TestCase;
use VersaORM\Schema\Blueprint;
use VersaORM\VersaORM;
use VersaORM\VersaORMException;

/**
 * Migraciones portables: agregar o quitar una columna si hace falta y cambiar su tipo.
 *
 * @group sqlite
 */
class AlterPortableTest extends TestCase
{
    private VersaORM $orm;

    protected function setUp(): void
    {
        $this->orm = new VersaORM(['driver' => 'sqlite', 'database' => ':memory:', 'debug' => true]);
        $this->orm->exec('PRAGMA foreign_keys = ON');
        $this->orm->exec("CREATE TABLE padres (id INTEGER PRIMARY KEY AUTOINCREMENT, nombre VARCHAR(20) DEFAULT 'a,b (c)', tasa INTEGER, CHECK (tasa >= 0))");
        $this->orm->exec('CREATE TABLE hijos (id INTEGER PRIMARY KEY, id_padre INTEGER REFERENCES padres(id) ON DELETE CASCADE)');
        $this->orm->exec('CREATE UNIQUE INDEX padres_nombre ON padres (nombre)');
        $this->orm->exec('CREATE TABLE bitacora (x INTEGER)');
        $this->orm->exec('CREATE TRIGGER padres_ai AFTER INSERT ON padres BEGIN INSERT INTO bitacora VALUES (new.id); END');
        $this->orm->exec("INSERT INTO padres (nombre, tasa) VALUES ('uno', 1), ('dos', 2), ('tres', 3)");
        $this->orm->exec('INSERT INTO hijos VALUES (1, 1), (2, 2)');
        $this->orm->exec('DELETE FROM padres WHERE id = 3');
    }

    public function testColumnaSoloSiNoExiste(): void
    {
        for ($i = 0; $i < 2; $i++) {
            $this->orm->schemaBuilder()->table('padres', static function (Blueprint $t): void {
                $t->string('rut', 12)->nullable()->ifNotExists();
                $t->string('nombre', 20)->ifNotExists();
            });
        }
        self::assertTrue($this->orm->schemaBuilder()->hasColumn('padres', 'rut'));
    }

    public function testQuitaSoloLasQueExisten(): void
    {
        for ($i = 0; $i < 2; $i++) {
            $this->orm->schemaBuilder()->table('hijos', static fn(Blueprint $t) => $t->dropColumnIfExists(['id_padre', 'nunca']));
        }
        self::assertFalse($this->orm->schemaBuilder()->hasColumn('hijos', 'id_padre'));
    }

    public function testCambiarTipoConservaTodo(): void
    {
        $this->orm->schemaBuilder()->table('padres', static fn(Blueprint $t) => $t->decimal('tasa', 10, 4)->nullable()->change());

        $tipo = array_column($this->orm->exec('PRAGMA table_info(padres)'), 'type', 'name')['tasa'];
        self::assertNotSame('INTEGER', $tipo);
        self::assertSame(['uno', 'dos'], array_column($this->orm->exec('SELECT nombre FROM padres ORDER BY id'), 'nombre'));
        self::assertCount(2, $this->orm->exec('SELECT id FROM hijos'), 'las filas hijas no se borran en cascada');
        self::assertSame([], $this->orm->exec('PRAGMA foreign_key_check'));
        self::assertSame(1, (int) $this->orm->exec('PRAGMA foreign_keys')[0]['foreign_keys']);

        // AUTOINCREMENT sigue después del 3 borrado; el disparador, el DEFAULT y las restricciones siguen vivos
        $this->orm->exec('INSERT INTO padres (tasa) VALUES (4.5)');
        self::assertSame(['4', 'a,b (c)'], array_map(strval(...), array_values($this->orm->exec('SELECT id, nombre FROM padres ORDER BY id DESC LIMIT 1')[0])));
        self::assertCount(4, $this->orm->exec('SELECT x FROM bitacora'));
        $fallas = 0;
        foreach (["INSERT INTO padres (nombre) VALUES ('uno')", "INSERT INTO padres (nombre, tasa) VALUES ('z', -1)"] as $sql) {
            try {
                $this->orm->exec($sql);
            } catch (VersaORMException) {
                $fallas++;
            }
        }
        self::assertSame(2, $fallas, 'índice único y CHECK');
        $this->orm->exec('DELETE FROM padres WHERE id = 1');
        self::assertCount(1, $this->orm->exec('SELECT id FROM hijos'), 'la clave foránea sigue apuntando a la tabla');
    }

    public function testEnTransaccionConClavesNoBorraNada(): void
    {
        $this->orm->beginTransaction();
        try {
            $this->orm->schemaBuilder()->table('padres', static fn(Blueprint $t) => $t->text('tasa')->change());
            self::fail('debía rechazarlo');
        } catch (VersaORMException $e) {
            self::assertStringContainsString('inside a transaction', $e->getMessage());
        } finally {
            $this->orm->rollBack();
        }
        self::assertCount(2, $this->orm->exec('SELECT id FROM hijos'));
    }

    public function testColumnaInexistente(): void
    {
        $this->expectException(VersaORMException::class);
        $this->orm->schemaBuilder()->table('padres', static fn(Blueprint $t) => $t->text('nada')->change());
    }
}
