<?php

declare(strict_types=1);

namespace VersaORM\Tests\SQLite;

use VersaORM\Traits\HasRelationships;
use VersaORM\VersaModel;
use VersaORM\VersaORMException;

class LazyUserModel extends VersaModel
{
    use HasRelationships;

    protected string $table = 'users';

    public function posts()
    {
        return $this->hasMany(LazyPostModel::class, 'user_id');
    }
}

class LazyPostModel extends VersaModel
{
    use HasRelationships;

    protected string $table = 'posts';

    public function user()
    {
        return $this->belongsTo(LazyUserModel::class, 'user_id');
    }
}

class FilaRebeldeModel extends VersaModel
{
    public function loadInstance($data, string $pk = 'id'): VersaModel
    {
        throw new \RuntimeException('No se puede cargar');
    }
}

/**
 * @group sqlite
 */
final class LazyLoadingReadOnlyTest extends TestCase
{
    protected function tearDown(): void
    {
        VersaModel::preventLazyLoading(false);
        parent::tearDown();
    }

    public function testSinPrevencionLaRelacionSeCargaAlLeerla(): void
    {
        $user = parent::$orm->table('users', LazyUserModel::class)->findOne();

        self::assertCount(2, $user->posts);
    }

    public function testConPrevencionLeerUnaRelacionNoCargadaLanzaExcepcion(): void
    {
        VersaModel::preventLazyLoading();
        $post = parent::$orm->table('posts', LazyPostModel::class)->findOne();

        try {
            $post->user;
            self::fail('Debió rechazar la carga perezosa');
        } catch (VersaORMException $e) {
            self::assertSame('LAZY_LOADING_PREVENTED', $e->getErrorCode());
            self::assertStringContainsString("->with('user')", $e->getMessage());
        }
    }

    public function testConPrevencionLaRelacionCargadaConWithSeLee(): void
    {
        VersaModel::preventLazyLoading();
        $user = parent::$orm->table('users', LazyUserModel::class)->with('posts')->findOne();

        self::assertCount(2, $user->posts);
        self::assertTrue(VersaModel::preventsLazyLoading());
    }

    public function testGetConWithCargaLasRelacionesPorLotes(): void
    {
        VersaModel::preventLazyLoading();
        // Más usuarios con posts: si fuera fila por fila, las consultas crecerían con ellos
        for ($i = 0; $i < 5; $i++) {
            $id = parent::$orm->table('users')->insertGetId(['name' => "U{$i}", 'email' => "u{$i}@example.com"]);
            parent::$orm->table('posts')->insert(['user_id' => $id, 'title' => "P{$i}", 'content' => 'c']);
        }
        parent::$orm->metricsReset();

        $filas = parent::$orm->table('users', LazyUserModel::class)->with('posts')->get();

        self::assertCount(8, $filas);
        self::assertCount(2, $filas[0]['posts']);
        $consultas = (int) (parent::$orm->metrics()['queries'] ?? 0);
        self::assertGreaterThanOrEqual(1, $consultas, 'el contador de consultas funciona');
        self::assertLessThanOrEqual(2, $consultas, 'una consulta para los usuarios y una para todos sus posts');
    }

    public function testGetDevuelveLaFilaTalCualSiNoPuedeCrearElModelo(): void
    {
        $filas = parent::$orm->table('users', FilaRebeldeModel::class)->orderBy('id', 'asc')->get();

        self::assertCount(3, $filas);
        self::assertSame('Alice', $filas[0]['name']);
    }

    public function testSoloLecturaDevuelveLoQueLee(): void
    {
        $total = parent::$orm->readOnly(static fn($orm): int => (int) $orm->table('users')->count());

        self::assertSame(3, $total);
    }

    public function testSoloLecturaRechazaEscriturasYNoDejaRastro(): void
    {
        try {
            parent::$orm->readOnly(static function ($orm): void {
                $orm->exec("INSERT INTO users (name, email) VALUES ('X', 'x@example.com')");
            });
            self::fail('Debió rechazar la escritura');
        } catch (\Throwable) {
            // El motor la rechaza
        }

        self::assertSame(3, (int) parent::$orm->table('users')->count());
        // Después vuelve a escribir con normalidad
        parent::$orm->exec("INSERT INTO users (name, email) VALUES ('Y', 'y@example.com')");
        self::assertSame(4, (int) parent::$orm->table('users')->count());
    }
}
