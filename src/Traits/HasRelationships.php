<?php

declare(strict_types=1);

namespace VersaORM\Traits;

use Exception;
use ReflectionClass;
use VersaORM\Relations\BelongsTo;
use VersaORM\Relations\BelongsToMany;
use VersaORM\Relations\HasMany;
use VersaORM\Relations\HasOne;
use VersaORM\Relations\Relation;
use VersaORM\VersaModel;
use VersaORM\VersaORMException;

use function array_key_exists;

trait HasRelationships
{
    /**
     * @var array<string, mixed>
     */
    protected array $relations = [];

    /**
     * Permite acceder a la relación como método: $modelo->relacion()
     * Retorna el objeto Relation para encadenar QueryBuilder.
     */
    public function __call($method, $arguments)
    {
        if (method_exists($this, $method)) {
            $relation = $this->{$method}();
            if ($relation instanceof Relation) {
                return $relation;
            }
        }

        throw new Exception("Método '{$method}' no existe o no es una relación válida en " . static::class);
    }

    public function __get($key)
    {
        if ($this->relationLoaded($key)) {
            return $this->relations[$key];
        }

        if (method_exists($this, $key) && $this->{$key}() instanceof Relation) {
            return $this->getRelationshipFromMethod($key);
        }

        return $this->getAttribute($key);
    }

    /**
     * Resuelve el nombre de tabla de un modelo relacionado.
     *
     * Antes se leía la propiedad por defecto `$table` por reflexión y, si no existía, se
     * usaba la literal 'dummy' — así que una subclase tipada que declara `$tableName`
     * (el mecanismo introducido para dar tipos al IDE) acababa consultando una tabla
     * inexistente llamada "dummy". Ahora se delega en el propio modelo, que ya sabe
     * resolver `$table`, `$tableName` y la inferencia por nombre de clase.
     *
     * @param class-string<VersaModel> $related
     */
    private static function resolveRelatedTable(string $related): string
    {
        $table = $related::tableName();

        if ($table !== '' && $table !== 'dummy') {
            return $table;
        }

        // Último recurso: la propiedad por defecto, por compatibilidad.
        $defaults = (new ReflectionClass($related))->getDefaultProperties();
        $raw = $defaults['table'] ?? '';

        return is_scalar($raw) && (string) $raw !== '' ? (string) $raw : $table;
    }

    /**
     * @param class-string<VersaModel> $related
     */
    public function hasOne(string $related, ?string $foreignKey = null, ?string $localKey = null): HasOne
    {
        $foreignKey ??= $this->getForeignKey();
        $localKey ??= $this->getKeyName();

        $table = self::resolveRelatedTable($related);

        $instance = new $related($table, $this->getOrm());

        return new HasOne($instance->newQuery(), $this, $foreignKey, $localKey);
    }

    /**
     * @param class-string<VersaModel> $related
     */
    public function hasMany(string $related, ?string $foreignKey = null, ?string $localKey = null): HasMany
    {
        $foreignKey ??= $this->getForeignKey();
        $localKey ??= $this->getKeyName();

        $table = self::resolveRelatedTable($related);

        $instance = new $related($table, $this->getOrm());

        return new HasMany($instance->newQuery(), $this, $foreignKey, $localKey);
    }

    /**
     * @param class-string<VersaModel> $related
     */
    public function belongsTo(
        string $related,
        ?string $foreignKey = null,
        ?string $ownerKey = null,
        ?string $relation = null,
    ): BelongsTo {
        $relation ??= $this->getRelationName();
        $foreignKey ??= $relation . '_id';

        $table = self::resolveRelatedTable($related);

        $instance = new $related($table, $this->getOrm());
        $ownerKey ??= $instance->getKeyName();

        return new BelongsTo($instance->newQuery(), $this, $foreignKey, $ownerKey, $relation);
    }

    /**
     * @param class-string<VersaModel> $related
     */
    public function belongsToMany(
        string $related,
        string $pivotTable,
        ?string $foreignPivotKey = null,
        ?string $relatedPivotKey = null,
        ?string $parentKey = null,
        ?string $relatedKey = null,
    ): BelongsToMany {
        $foreignPivotKey ??= $this->getForeignKey();
        $relatedPivotKey ??= (new $related('dummy', $this->getOrm()))->getForeignKey();
        $parentKey ??= $this->getKeyName();

        $table = self::resolveRelatedTable($related);

        $instance = new $related($table, $this->getOrm());
        $relatedKey ??= $instance->getKeyName();

        return new BelongsToMany(
            $instance->newQuery(),
            $this,
            $pivotTable,
            $foreignPivotKey,
            $relatedPivotKey,
            $parentKey,
            $relatedKey,
        );
    }

    /**
     * @return array<string, mixed>
     */
    public function getRelations(): array
    {
        return $this->relations;
    }

    public function getRelationValue(string $key): mixed
    {
        if ($this->relationLoaded($key)) {
            return $this->relations[$key];
        }

        if (method_exists($this, $key)) {
            return $this->getRelationshipFromMethod($key);
        }

        return null;
    }

    public function relationLoaded(string $key): bool
    {
        return array_key_exists($key, $this->relations);
    }

    public function setRelation(string $relation, mixed $value): void
    {
        if ($value instanceof Relation) {
            $this->relations[$relation] = $value->getResults();
        } else {
            $this->relations[$relation] = $value;
        }
    }

    /**
     * Carga la relación ahora: la usa with() (aunque la carga perezosa esté desactivada), porque así se pidió.
     */
    public function loadRelation(string $method): mixed
    {
        if ($this->relationLoaded($method)) {
            return $this->relations[$method];
        }

        $relation = $this->{$method}();
        if (!$relation instanceof Relation) {
            throw new Exception('Relationship method must return an object of type Relation.');
        }
        $result = $relation->getResults();
        $this->relations[$method] = $result;

        return $result;
    }

    protected function getRelationshipFromMethod(string $method): mixed
    {
        if (VersaModel::preventsLazyLoading()) {
            throw new VersaORMException(
                sprintf(
                    "La relación '%s' de %s no se cargó: usa ->with('%s') en la consulta (carga perezosa desactivada).",
                    $method,
                    static::class,
                    $method,
                ),
                'LAZY_LOADING_PREVENTED',
            );
        }

        return $this->loadRelation($method);
    }
}
