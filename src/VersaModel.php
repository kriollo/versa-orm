<?php

declare(strict_types=1);

namespace VersaORM;

/**
 * VersaModel - Modelo base ActiveRecord para VersaORM.
 *
 * PROPÓSITO: Representa un registro individual de la base de datos como objeto
 * RETORNA: Siempre objetos manipulables (store, trash, propiedades dinámicas)
 * USO: Para operaciones CRUD individuales y manipulación de registros
 *
 * @version 1.8.8
 *
 * @author  VersaORM Team
 * @license MIT
 */

use DateTime;
use DateTimeInterface;
use Exception;
use ReflectionClass;
use Throwable;
use VersaORM\Interfaces\TypedModelInterface;
use VersaORM\Relations\BelongsToMany;
use VersaORM\Relations\HasMany;
use VersaORM\Traits\HasRelationships;
use VersaORM\Traits\HasStrongTyping;

use function assert;
use function count;
use function in_array;
use function is_array;
use function is_bool;
use function is_float;
use function is_int;
use function is_object;
use function is_string;
use function strlen;

class VersaModel implements TypedModelInterface
{
    use HasRelationships;
    use HasStrongTyping {
        HasStrongTyping::getPropertyTypes as protected traitGetPropertyTypes;
        HasStrongTyping::castToPhpType as protected traitCastToPhpType;
    }

    /** Ver preventLazyLoading(): una sola bandera para todos los modelos, también los que repiten el trait. */
    private static bool $preventLazyLoading = false;

    // Métodos y traits ya definidos arriba

    /**
     * Listeners de eventos por modelo.
     *
     * @var array<string, array<int, callable>>
     */
    protected static array $eventListeners = [];

    protected string $table;

    /**
     * Nombre de la tabla asociada al modelo.
     * Las subclases pueden sobreescribir esta propiedad para definir la tabla explícitamente.
     * Si no se define, se infiere automáticamente desde el nombre de la clase (CamelCase → snake_case plural).
     *
     * @example protected static string $tableName = 'users';
     */
    protected static string $tableName = '';

    /** @var array<string, array<string, array{type?: string, values?: array<int, string>, max_length?: int, nullable?: bool}>> */
    public static array $propertyTypeRegistryIntern = [];

    /**
     * Campos que pueden ser asignados masivamente.
     * Si está vacío, se usa $guarded para determinar campos protegidos.
     *
     * @var array<string>
     */
    protected array $fillable = [];

    /**
     * Campos protegidos contra asignación masiva.
     * Por defecto protege todos los campos ('*').
     *
     * @var array<string>
     */
    protected array $guarded = ['*'];

    /**
     * Reglas de validación personalizadas del modelo.
     * Pueden ser sobrescritas por modelos específicos.
     *
     * @var array<string, array<string>>
     */
    protected array $rules = [];

    /**
     * @var array<string, mixed>|VersaORM|null
     */
    private $orm; // Puede ser array (config) o instancia de VersaORM

    /**
     * Atributos dinámicos del modelo cargados desde la base de datos o asignados.
     * En modo lazy-loading, contiene valores sin castear que serán convertidos en __get().
     *
     * @var array<string, mixed>
     */
    private array $attributes = [];

    /**
     * Cache de atributos ya casteados para evitar re-casting en múltiples accesos.
     * Clave: nombre del atributo, Valor: valor casteado.
     *
     * @var array<string, mixed>
     */
    private array $castingCache = [];

    /**
     * Conjunto de atributos que ya han sido casteados (para diferenciar null real de no-casteado).
     *
     * @var array<string, true>
     */
    private array $castedAttributes = [];

    private static ?VersaORM $ormInstance = null;

    /**
     * Guardia interna para detectar recursión en store()/save().
     * Protege contra hooks (beforeSave, afterSave, eventos) que llamen
     * accidentalmente a store() o save() de nuevo.
     */
    private bool $storeInProgress = false;

    /**
     * @param array<string, mixed>|VersaORM|null $orm
     */
    public function __construct(string $table, $orm)
    {
        $this->table = $table;
        $this->orm = $orm;
    }

    /**
     * Asignar valor a un atributo con casting automático.
     * Nota: Para mass assignment seguro, usar fill() en su lugar.
     */
    public function __set(string $key, mixed $value): void
    {
        // Aplicar mutadores y casting si el trait HasStrongTyping está disponible
        if (method_exists($this, 'applyMutator')) {
            $value = $this->applyMutator($key, $value);
        }

        $this->attributes[$key] = $value;
    }

    /**
     * Con true, leer una relación que no se cargó con with() lanza una excepción en vez de consultarla: cada acceso
     * perezoso dentro de un ciclo es una consulta por fila (N+1). Pensado para desarrollo y pruebas.
     */
    public static function preventLazyLoading(bool $prevent = true): void
    {
        self::$preventLazyLoading = $prevent;
    }

    public static function preventsLazyLoading(): bool
    {
        return self::$preventLazyLoading;
    }

    /**
     * Obtener el valor de un atributo con casting automático (lazy).
     *
     * @return mixed
     */
    public function __get(string $key)
    {
        // Atajos para $this->orm y $this->db
        if ($key === 'orm' || $key === 'db') {
            return self::orm();
        }

        if (isset($this->attributes[$key])) {
            // Implementar lazy casting: si no ha sido casteado, hacerlo ahora y cachearlo
            if (!isset($this->castedAttributes[$key])) {
                try {
                    $this->castingCache[$key] = $this->castToPhpType($key, $this->attributes[$key]);
                    $this->castedAttributes[$key] = true;
                } catch (Throwable) {
                    // Fallback: usar valor sin castear
                    $this->castingCache[$key] = $this->attributes[$key];
                    $this->castedAttributes[$key] = true;
                }
            }

            return $this->castingCache[$key] ?? null;
        }

        if ($this->relationLoaded($key)) {
            return $this->relations[$key];
        }

        if (method_exists($this, $key)) {
            return $this->getRelationshipFromMethod($key);
        }

        return null;
    }

    /**
     * Verificar si existe un atributo.
     */
    public function __isset(string $key): bool
    {
        return isset($this->attributes[$key]);
    }

    /**
     * Eliminar un atributo.
     */
    public function __unset(string $key): void
    {
        unset($this->attributes[$key]);
    }

    /**
     * Devuelve el nombre de la tabla asociada al modelo.
     *
     * Orden de resolución:
     *  1. `static::$tableName` (el mecanismo de subclases tipadas),
     *  2. la propiedad `$table`,
     *  3. inferencia por nombre de clase.
     *
     * El paso 1 faltaba, así que una subclase que sólo declaraba `$tableName` quedaba
     * resuelta por inferencia —o como 'dummy' al resolver relaciones— en vez de usar el
     * nombre declarado.
     */
    public static function tableName(): string
    {
        if (static::$tableName !== '') {
            return static::$tableName;
        }
        $cls = static::class;
        $vars = get_class_vars($cls);

        if (isset($vars['table']) && is_string($vars['table']) && $vars['table'] !== '') {
            return $vars['table'];
        }
        $class = (new ReflectionClass($cls))->getShortName();
        // Convertir CamelCase a snake_case
        $snakeCased = preg_replace('/(?<!^)[A-Z]/', '_$0', $class);
        $table = strtolower($snakeCased ?? $class);
        if (str_ends_with($table, 'y')) {
            $table = substr($table, 0, -1) . 'ies';
        } else {
            $table .= 's';
        }

        return $table;
    }

    /**
     * Limpia todos los listeners de eventos registrados (para testing).
     */
    public static function clearEventListeners(): void
    {
        static::$eventListeners = [];
    }

    /**
     * Registrar un listener para un evento del ciclo de vida.
     *
     * @param string $event Nombre del evento (creating, created, updating, etc.)
     * @param callable $listener Callback que recibe ($model, ModelEvent $event)
     */
    public static function on(string $event, callable $listener): void
    {
        static::$eventListeners[$event][] = $listener;
    }

    /**
     * Wrapper explícito para garantizar que el cargador vea la implementación.
     *
     * @return array<string,array<string,mixed>>
     */
    #[\Override]
    public static function getPropertyTypes(): array
    {
        // Usar late static binding para que static::class dentro del trait
        // refleje correctamente la subclase (p.ej. TestTypedModel) y pueda
        // descubrir su método protected static definePropertyTypes().
        return static::traitGetPropertyTypes();
    }

    /**
     * Wrapper explícito para el método de casting a PHP.
     *
     * @param mixed $value
     *
     * @return mixed
     */
    #[\Override]
    public function castToPhpType(string $property, $value)
    {
        return $this->traitCastToPhpType($property, $value);
    }

    /* =============================================================
     * Accesos simplificados solicitados: $this->orm / $this->db y
     * self::orm() / self::db() para evitar repetir getGlobalORM().
     * ============================================================= */
    /** Obtiene instancia global o lanza excepción clara. */
    public static function orm(): VersaORM
    {
        if (!self::$ormInstance instanceof VersaORM) {
            throw new VersaORMException('No global ORM instance set. Call VersaModel::setORM() first.');
        }

        return self::$ormInstance;
    }

    /** Alias semántico (db). */
    public static function db(): VersaORM
    {
        return self::orm();
    }

    /**
     * Configura la instancia global del ORM para métodos estáticos.
     */
    public static function setORM(?VersaORM $orm): void
    {
        self::$ormInstance = $orm;
    }

    /**
     * Obtiene la instancia global del ORM.
     */
    public static function getGlobalORM(): ?VersaORM
    {
        return self::$ormInstance;
    }

    /**
     * Congela o descongela este modelo específico.
     * Esto bloquea operaciones DDL en el esquema relacionado con este modelo.
     *
     * @throws VersaORMException
     */
    public static function freeze(bool $frozen = true): void
    {
        if (!self::$ormInstance instanceof VersaORM) {
            throw new VersaORMException(
                'No global ORM instance set. Call VersaModel::setORM() first.',
                'NO_ORM_INSTANCE',
            );
        }

        $modelClass = static::class;
        self::$ormInstance->freezeModel($modelClass, $frozen);
    }

    /**
     * Verifica si este modelo está congelado.
     *
     * @throws VersaORMException
     */
    public static function isFrozen(): bool
    {
        if (!self::$ormInstance instanceof VersaORM) {
            throw new VersaORMException(
                'No global ORM instance set. Call VersaModel::setORM() first.',
                'NO_ORM_INSTANCE',
            );
        }

        $modelClass = static::class;

        return self::$ormInstance->isModelFrozen($modelClass);
    }

    /**
     * Rellena el modelo con un array de atributos respetando Mass Assignment.
     *
     * @param array<string, mixed> $attributes
     *
     * @throws VersaORMException
     */
    public function fill(array $attributes): self
    {
        $fillableAttributes = $this->filterFillableAttributes($attributes);

        foreach ($fillableAttributes as $key => $value) {
            $this->attributes[$key] = $value;
        }

        return $this;
    }

    /**
     * Valida los datos del modelo según las reglas definidas y el esquema de la base de datos.
     *
     * @throws VersaORMException
     *
     * @return array<string> Array de errores de validación (vacío si es válido)
     */
    public function validate(): array
    {
        $errors = [];

        // Validaciones automáticas desde esquema (se implementará con metadata del CLI Rust)
        $schemaValidationErrors = $this->validateAgainstSchema();
        $errors = array_merge($errors, $schemaValidationErrors);

        // Validaciones personalizadas del modelo
        $customValidationErrors = $this->validateCustomRules();

        return array_merge($errors, $customValidationErrors);
    }

    /**
     * Carga la configuración de mapeo de tipos desde el archivo JSON.
     *
     * @throws VersaORMException
     *
     * @return array<string, mixed>
     */
    public static function loadTypeMappingConfig(string $configPath): array
    {
        if (!file_exists($configPath)) {
            throw new VersaORMException("Type mapping configuration file not found: {$configPath}");
        }

        $content = file_get_contents($configPath);

        if ($content === false) {
            throw new VersaORMException("Could not read type mapping configuration file: {$configPath}");
        }

        $config = json_decode($content, true);

        if (json_last_error() !== JSON_ERROR_NONE) {
            throw new VersaORMException('Invalid JSON in type mapping configuration: ' . json_last_error_msg());
        }

        return $config;
    }

    /**
     * Convierte un valor según el mapping avanzado definido en el archivo JSON.
     *
     * @param array<string, mixed> $fieldSchema
     *
     * @throws VersaORMException
     *
     * @return mixed
     */
    public function convertValueByTypeMapping(string $field, mixed $value, array $fieldSchema)
    {
        $type = $fieldSchema['type'] ?? null;

        if (!$type) {
            throw new VersaORMException("Type mapping not defined for field: {$field}");
        }

        switch ($type) {
            case 'integer':
            case 'int':
                if (is_numeric($value) || is_string($value) || is_bool($value)) {
                    return (int) $value;
                }
                return 0;
            case 'float':
            case 'double':
            case 'decimal':
                if (is_numeric($value) || is_string($value) || is_bool($value)) {
                    return (float) $value;
                }
                return 0.0;
            case 'boolean':
            case 'bool':
                return (bool) $value;
            case 'string':
                if (is_scalar($value) || is_object($value) && method_exists($value, '__toString')) {
                    return (string) $value;
                }
                return '';
            case 'json':
                if (is_string($value)) {
                    return json_decode($value, true);
                }

                return $value;
            case 'uuid':
                return is_scalar($value) ? (string) $value : ''; // Assuming validation has ensured UUID format
            case 'array':
                if (is_string($value)) {
                    $decoded = json_decode($value, true);

                    return $decoded ?? [$value];
                }

                return is_array($value) ? $value : [$value];
            case 'set':
            case 'enum':
                if (is_string($value)) {
                    // For SET and ENUM, we might have comma-separated values
                    return explode(',', $value);
                }

                return is_array($value) ? $value : [$value];
            default:
                return $value;
        }
    }

    /**
     * Cargar los datos del modelo desde la base de datos (método de instancia).
     *
     * @param array<string, mixed>|int|string $data Puede ser un ID para buscar o un array de datos para cargar directamente
     */
    public function loadInstance($data, string $pk = 'id'): self
    {
        $this->assertSafeModelTable();
        self::assertSafeSqlIdentifier($pk, 'primary key');

        // Si $data es un array, cargar directamente los datos
        if (is_array($data)) {
            // Separar los datos normales de las relaciones
            $relations = [];
            $attributes = [];

            foreach ($data as $key => $value) {
                $keyStr = (string) $key;

                // El orden importa: method_exists() se evaluaba primero y corría para cada
                // celda de cada fila, aunque esta comprobación barata descarta ~todas las
                // columnas escalares (una relación siempre llega como array u objeto).
                if ((is_array($value) || is_object($value)) && method_exists($this, $keyStr)) {
                    $relations[$keyStr] = $value;
                } else {
                    $attributes[$keyStr] = $value;
                }
            }

            // Cargar los atributos directamente sin casting (lazy-loading)
            // El casting se hará bajo demanda en __get()
            $this->attributes = $attributes;
            // Limpiar el cache de casting para esta nueva carga
            $this->castingCache = [];
            $this->castedAttributes = [];

            // Cargar las relaciones encontradas
            foreach ($relations as $relationName => $relationData) {
                // Convertir los datos de la relación en instancias de modelo apropiadas
                if (method_exists($this, $relationName)) {
                    /** @phpstan-ignore-next-line */
                    $relationInstance = $this->{$relationName}();

                    if ($relationInstance instanceof HasMany || $relationInstance instanceof BelongsToMany) {
                        // Para relaciones "many", convertir cada elemento del array en un modelo
                        $modelInstances = [];

                        if (is_array($relationData)) {
                            $relatedModelClass = $relationInstance->query->getModelInstance()::class;
                            $relatedTable = $relationInstance->query->getTable();

                            foreach ($relationData as $relatedRecord) {
                                if (!is_array($relatedRecord)) {
                                    continue;
                                }

                                $relatedModel = new $relatedModelClass($relatedTable, $this->orm);
                                /** @var array<string, mixed> $relatedRecordNormal */
                                $relatedRecordNormal = [];
                                foreach ($relatedRecord as $k => $v) {
                                    $relatedRecordNormal[(string) $k] = $v;
                                }
                                $relatedModel->loadInstance($relatedRecordNormal);
                                $modelInstances[] = $relatedModel;
                            }
                        }
                        $this->relations[$relationName] = $modelInstances;
                    } elseif (is_array($relationData)) {
                        // Para relaciones "one", convertir el único registro en un modelo
                        $relatedModelClass = $relationInstance->query->getModelInstance()::class;
                        $relatedTable = $relationInstance->query->getTable();
                        $relatedModel = new $relatedModelClass($relatedTable, $this->orm);
                        /** @var array<string, mixed> $relationDataNormal */
                        $relationDataNormal = [];
                        foreach ($relationData as $rk => $rv) {
                            $relationDataNormal[(string) $rk] = $rv;
                        }
                        $relatedModel->loadInstance($relationDataNormal);
                        $this->relations[$relationName] = $relatedModel;
                    } else {
                        $this->relations[$relationName] = $relationData;
                    }
                } else {
                    // Si no hay método de relación, almacenar como está
                    $this->relations[$relationName] = $relationData;
                }
            }

            // Evento: retrieved
            $this->fireEvent('retrieved');

            return $this;
        }

        // Si es un ID, buscar en la base de datos
        $orm = $this->orm ?? self::$ormInstance;

        if (!$orm instanceof VersaORM) {
            throw new Exception('No ORM instance available for load operation');
        }

        $result = $orm->exec("SELECT * FROM {$this->table} WHERE {$pk} = ?", [$data]);

        if (is_array($result) && $result !== [] && is_array($result[0])) {
            // Usar loadInstance para aplicar casting correctamente
            /** @var array<string, mixed> $rowData */
            $rowData = [];
            foreach ($result[0] as $k => $v) {
                $rowData[(string) $k] = $v;
            }
            $this->loadInstance($rowData);
        } else {
            throw new Exception('Record not found or invalid result format');
        }

        return $this;
    }

    // ========== HOOKS DE CICLO DE VIDA (puntos de extensión para subclases) ==========

    /**
     * Hook invocado antes de cualquier INSERT o UPDATE.
     * Sobreescriba este método en su subclase en lugar de store() o save().
     *
     * @example
     *   protected function beforeSave(): void { $this->slug = slugify($this->name); }
     */
    protected function beforeSave(): void {}

    /**
     * Hook invocado después de un INSERT o UPDATE exitoso.
     */
    protected function afterSave(): void {}

    /**
     * Hook invocado antes de un INSERT nuevo.
     */
    protected function beforeCreate(): void {}

    /**
     * Hook invocado después de un INSERT exitoso.
     */
    protected function afterCreate(): void {}

    /**
     * Hook invocado antes de un UPDATE.
     */
    protected function beforeUpdate(): void {}

    /**
     * Hook invocado después de un UPDATE exitoso.
     */
    protected function afterUpdate(): void {}

    /**
     * Hook invocado antes de un DELETE.
     * Puede usarse para lógica de soft-delete o validaciones previas al borrado.
     */
    protected function beforeDelete(): void {}

    /**
     * Hook invocado después de un DELETE exitoso.
     */
    protected function afterDelete(): void {}

    /**
     * Hook invocado después de cargar un registro desde la base de datos.
     */
    protected function afterRetrieve(): void {}

    // ========== CRUD PRINCIPAL (final — usar hooks para personalizar) ==========

    /**
     * Guardar el modelo en la base de datos.
     * Ejecuta validación antes de guardar.
     * Si el modo freeze está desactivado, creará automáticamente columnas faltantes.
     * Devuelve el ID (existente o insertado) si puede determinarse.
     *
     * ⚠️  No sobreescriba este método en subclases.
     *     Use los hooks beforeSave() / afterSave() / beforeCreate() / afterCreate()
     *     / beforeUpdate() / afterUpdate() o registre listeners con static::on().
     *
     * @throws VersaORMException
     */
    final public function store(): int|string|null
    {
        if ($this->storeInProgress) {
            throw new VersaORMException(
                'Recursión infinita detectada en store() sobre '
                . static::class
                . '. '
                . 'No sobreescriba store() — use los hooks beforeSave() / afterSave() en su lugar.',
                'RECURSIVE_STORE',
            );
        }
        $this->storeInProgress = true;
        try {
            $this->assertSafeModelTable();

            // Ejecutar validación antes de guardar
            $validationErrors = $this->validate();
            if ($validationErrors !== []) {
                throw new VersaORMException(
                    'Validation failed: ' . implode(', ', $validationErrors),
                    'VALIDATION_ERROR',
                    null,
                    [],
                    ['errors' => $validationErrors, 'attributes' => $this->attributes],
                );
            }

            // Evento: saving (antes de cualquier operación)
            if (!$this->fireEvent('saving')) {
                return null;
            }

            $orm = $this->orm ?? self::$ormInstance;
            if (!$orm instanceof VersaORM) {
                throw new VersaORMException('No ORM instance available for store operation', 'NO_ORM_INSTANCE');
            }
            // Si no hay atributos (modelo vacío), no intentar insertar timestamps
            // ni llamar al motor de base de datos: lanzar excepción esperada por tests.
            if ($this->attributes === []) {
                throw new VersaORMException('No data to insert', 'NO_DATA_TO_INSERT');
            }

            // Usar la timezone configurada en el ORM para evitar desfases al persistir timestamps naive.
            // $orm ya está estrechado a VersaORM más arriba, y VersaORM declara
            // getTimezone(), así que el method_exists() era siempre true.
            $ormTimezone = $orm->getTimezone();
            if ($ormTimezone === '') {
                $ormTimezone = date_default_timezone_get();
            }
            $now = new \DateTimeImmutable('now', new \DateTimeZone($ormTimezone));
            if (isset($this->attributes['id'])) {
                // UPDATE: actualizar updated_at para que exista durante la verificación de columnas
                $this->attributes['updated_at'] = $now;
            } else {
                // INSERT: establecer created_at y updated_at solo si no fueron provistos
                if (!array_key_exists('created_at', $this->attributes) || $this->attributes['created_at'] === null) {
                    $this->attributes['created_at'] = $now;
                }
                if (!array_key_exists('updated_at', $this->attributes) || $this->attributes['updated_at'] === null) {
                    $this->attributes['updated_at'] = $now;
                }
            }

            // Intentar asegurar que tabla/columnas existan si freeze está desactivado
            try {
                $this->ensureColumnsExist($orm);
            } catch (VersaORMException $e) {
                // Si la tabla no existe, crearla mínimamente y reintentar ensureColumnsExist
                if (
                    stripos($e->getMessage(), 'no such table') !== false
                    || stripos($e->getMessage(), 'doesn\'t exist') !== false
                ) {
                    $this->createBaseTableIfMissing($orm);
                    $this->ensureColumnsExist($orm);
                }
            }

            if (isset($this->attributes['id'])) {
                // UPDATE existente
                if (!$this->fireEvent('updating')) {
                    return null;
                }
                $fields = [];
                $params = [];
                foreach ($this->attributes as $key => $value) {
                    if ($key === 'id') {
                        continue;
                    }

                    self::assertSafeSqlIdentifier($key, 'column');

                    $fields[] = "{$key} = ?";
                    $params[] = $this->prepareValueForDatabase($key, $value);
                }
                $params[] = $this->attributes['id'];
                if ($fields !== []) { // Sólo ejecutar si hay algo que actualizar
                    $sql = "UPDATE {$this->table} SET " . implode(', ', $fields) . ' WHERE id = ?';
                    $orm->exec($sql, $params);
                }
                $this->fireEvent('updated');
                $this->fireEvent('saved');

                return $this->attributes['id'];
            }

            // INSERT nuevo - filtrar campos que no deben insertarse manualmente
            if (!$this->fireEvent('creating')) {
                return null;
            }
            // timestamps ya asignados antes de ensureColumnsExist
            $filteredAttributes = $this->attributes;
            unset($filteredAttributes['id']); // No insertar ID manualmente
            // Preparar valores para la base de datos (convertir DateTime a string, etc.)
            $preparedAttributes = [];
            foreach ($filteredAttributes as $key => $value) {
                self::assertSafeSqlIdentifier($key, 'column');
                $preparedAttributes[$key] = $this->prepareValueForDatabase($key, $value);
            }
            if ($preparedAttributes === []) {
                throw new VersaORMException('No data to insert', 'NO_DATA_TO_INSERT');
            }

            // Intentar obtener el ID en forma nativa usando el QueryBuilder
            try {
                /** @var int|null $newId */
                $newId = $orm->table($this->table)->insertGetId($preparedAttributes);
                if ($newId !== null && $newId !== '') {
                    // Normalizar a int si es numérico
                    $this->attributes['id'] = is_numeric($newId) ? (int) $newId : $newId;
                    $this->fireEvent('created');
                    $this->fireEvent('saved');

                    return $this->attributes['id']; // Insert completado con ID asignado
                }
            } catch (Throwable $e) {
                // Temporal: relanzar la excepción para diagnóstico directo en tests/CLI
                if ($orm->isDebugMode()) {
                    throw $e;
                }

                // Continuar con fallback silencioso en modo no-debug
                // @todo: Loguear el error original si hay logger disponible
            }

            // Si llegamos aquí y no hay ID, es un error crítico en modo estricto.
            // La lógica de fallback anterior (buscar max(id)) es insegura en concurrencia.
            throw new VersaORMException('Could not determine ID for inserted record.', 'INSERT_FAILED_NO_ID');
        } finally {
            $this->storeInProgress = false;
        }
    }

    /**
     * Guarda el modelo y devuelve el ID insertado (si aplica). En updates devuelve el ID existente.
     * No lanza excepción adicional más allá de las de store().
     */
    final public function storeAndGetId(): int|string|null
    {
        return $this->store();
    }

    /**
     * Upsert (insertar o actualizar) el modelo usando claves únicas.
     *
     * @param array<int, string> $uniqueKeys Columnas que determinan duplicados
     * @param array<int, string> $updateColumns Columnas a actualizar en caso de duplicado (opcional)
     *
     * @throws VersaORMException Si los datos son inválidos
     *
     * @return array<string, mixed> Información sobre la operación realizada
     */
    public function upsert(array $uniqueKeys, array $updateColumns = []): array
    {
        if ($this->attributes === []) {
            throw new VersaORMException('upsert requires model data', 'NO_DATA_FOR_UPSERT');
        }

        if ($uniqueKeys === []) {
            throw new VersaORMException('upsert requires unique keys to detect duplicates', 'NO_UNIQUE_KEYS');
        }

        // Ejecutar validación antes de upsert
        $validationErrors = $this->validate();

        if ($validationErrors !== []) {
            throw new VersaORMException(
                'Validation failed: ' . implode(', ', $validationErrors),
                'VALIDATION_ERROR',
                null,
                [],
                ['errors' => $validationErrors, 'attributes' => $this->attributes],
            );
        }

        $orm = $this->orm ?? self::$ormInstance;

        if (!$orm instanceof VersaORM) {
            throw new VersaORMException('No ORM instance available for upsert operation', 'NO_ORM_INSTANCE');
        }

        // Verificar y crear columnas faltantes si freeze está desactivado
        $this->ensureColumnsExist($orm);

        // Usar el QueryBuilder para hacer upsert
        $result = $orm->table($this->table)->upsert($this->attributes, $uniqueKeys, $updateColumns);

        // Mapear 'operation' a 'action' para consistencia con API
        if (isset($result['operation'])) {
            $result['action'] = $result['operation'];
        }

        // Si fue exitoso y se insertó un nuevo registro, actualizar el ID si es posible
        if (isset($result['operation']) && $result['operation'] === 'inserted_or_updated') {
            // Intentar obtener el ID del registro después del upsert
            $whereConditions = [];

            foreach ($uniqueKeys as $key) {
                if (!isset($this->attributes[$key])) {
                    continue;
                }

                $whereConditions[$key] = $this->attributes[$key];
            }

            if ($whereConditions !== []) {
                $query = $orm->table($this->table);

                foreach ($whereConditions as $key => $value) {
                    $query->where($key, '=', $value);
                }
                $updated = $query->firstArray();

                if ($updated && isset($updated['id'])) {
                    $this->attributes['id'] = $updated['id'];
                }
            }
        }

        return $result;
    }

    /**
     * Método save() inteligente - Detecta automáticamente si insertar o actualizar.
     * Utiliza la clave primaria para determinar la operación.
     *
     * ⚠️  No sobreescriba este método. Use los hooks beforeSave() / afterSave()
     *     o registre listeners con static::on().
     *
     * @param string $primaryKey Nombre de la clave primaria (default: 'id')
     *
     * @throws VersaORMException Si los datos son inválidos
     *
     * @return array<string, mixed> Información sobre la operación realizada
     */
    final public function save(string $primaryKey = 'id'): array
    {
        if ($this->storeInProgress) {
            throw new VersaORMException(
                'Recursión infinita detectada en save() sobre '
                . static::class
                . '. '
                . 'No sobreescriba save() — use los hooks beforeSave() / afterSave() en su lugar.',
                'RECURSIVE_STORE',
            );
        }
        $this->storeInProgress = true;
        try {
            if ($this->attributes === []) {
                throw new VersaORMException('save requires model data', 'NO_DATA_FOR_SAVE');
            }

            // Ejecutar validación antes de guardar
            $validationErrors = $this->validate();

            if ($validationErrors !== []) {
                throw new VersaORMException(
                    'Validation failed: ' . implode(', ', $validationErrors),
                    'VALIDATION_ERROR',
                    null,
                    [],
                    ['errors' => $validationErrors, 'attributes' => $this->attributes],
                );
            }

            $orm = $this->orm ?? self::$ormInstance;

            if (!$orm instanceof VersaORM) {
                throw new VersaORMException('No ORM instance available for save operation', 'NO_ORM_INSTANCE');
            }

            // Verificar y crear columnas faltantes si freeze está desactivado
            $this->ensureColumnsExist($orm);

            // Usar el QueryBuilder para hacer save inteligente
            $result = $orm->table($this->table)->save($this->attributes, $primaryKey);

            // Mapear 'operation' a 'action' para consistencia con API
            if (isset($result['operation'])) {
                $result['action'] = $result['operation'];
            }

            // Actualizar el modelo con los datos devueltos
            if (isset($result['id'])) {
                $this->attributes[$primaryKey] = $result['id'];
            }

            return $result;
        } finally {
            $this->storeInProgress = false;
        }
    }

    /**
     * Método insertOrUpdate() - Verifica existencia y decide operación.
     *
     * @param array<int, string> $uniqueKeys Columnas para verificar existencia
     * @param array<int, string> $updateColumns Columnas a actualizar (opcional)
     *
     * @throws VersaORMException Si los datos son inválidos
     *
     * @return array<string, mixed> Información sobre la operación realizada
     */
    public function insertOrUpdate(array $uniqueKeys, array $updateColumns = []): array
    {
        if ($this->attributes === []) {
            throw new VersaORMException('insertOrUpdate requires model data', 'NO_DATA_FOR_INSERT_OR_UPDATE');
        }

        if ($uniqueKeys === []) {
            throw new VersaORMException('insertOrUpdate requires unique keys to check existence', 'NO_UNIQUE_KEYS');
        }

        // Ejecutar validación antes de la operación
        $validationErrors = $this->validate();

        if ($validationErrors !== []) {
            throw new VersaORMException(
                'Validation failed: ' . implode(', ', $validationErrors),
                'VALIDATION_ERROR',
                null,
                [],
                ['errors' => $validationErrors, 'attributes' => $this->attributes],
            );
        }

        $orm = $this->orm ?? self::$ormInstance;

        if (!$orm instanceof VersaORM) {
            throw new VersaORMException('No ORM instance available for insertOrUpdate operation', 'NO_ORM_INSTANCE');
        }

        // Verificar y crear columnas faltantes si freeze está desactivado
        $this->ensureColumnsExist($orm);

        // Usar el QueryBuilder para hacer insertOrUpdate
        $result = $orm->table($this->table)->insertOrUpdate($this->attributes, $uniqueKeys, $updateColumns);

        // Mapear 'operation' a 'action' para consistencia con API
        if (isset($result['operation'])) {
            $result['action'] = $result['operation'];
        }

        return $result;
    }

    /**
     * Método createOrUpdate() con condiciones personalizadas.
     *
     * @param array<string, mixed> $conditions Condiciones personalizadas para verificar existencia
     * @param array<int, string> $updateColumns Columnas a actualizar (opcional)
     *
     * @throws VersaORMException Si los datos son inválidos
     *
     * @return array<string, mixed> Información sobre la operación realizada
     */
    public function createOrUpdate(array $conditions, array $updateColumns = []): array
    {
        if ($this->attributes === []) {
            throw new VersaORMException('createOrUpdate requires model data', 'NO_DATA_FOR_CREATE_OR_UPDATE');
        }

        if ($conditions === []) {
            throw new VersaORMException('createOrUpdate requires conditions to check existence', 'NO_CONDITIONS');
        }

        // Ejecutar validación antes de la operación
        $validationErrors = $this->validate();

        if ($validationErrors !== []) {
            throw new VersaORMException(
                'Validation failed: ' . implode(', ', $validationErrors),
                'VALIDATION_ERROR',
                null,
                [],
                ['errors' => $validationErrors, 'attributes' => $this->attributes],
            );
        }

        $orm = $this->orm ?? self::$ormInstance;

        if (!$orm instanceof VersaORM) {
            throw new VersaORMException('No ORM instance available for createOrUpdate operation', 'NO_ORM_INSTANCE');
        }

        // Verificar y crear columnas faltantes si freeze está desactivado
        $this->ensureColumnsExist($orm);

        // Usar el QueryBuilder para hacer createOrUpdate
        $result = $orm->table($this->table)->createOrUpdate($this->attributes, $conditions, $updateColumns);

        // Mapear 'operation' a 'action' para consistencia con API
        if (isset($result['operation'])) {
            $result['action'] = $result['operation'];
        }

        // Actualizar el modelo con el ID si se creó un nuevo registro
        if (isset($result['id'])) {
            $this->attributes['id'] = $result['id'];
        }

        return $result;
    }

    /**
     * Auto-detectar claves únicas desde el esquema de la tabla.
     *
     * @throws VersaORMException Si no se puede obtener información del esquema
     *
     * @return array<string> Lista de columnas que forman claves únicas
     */
    public function getUniqueKeys(): array
    {
        $orm = $this->orm ?? self::$ormInstance;

        if (!$orm instanceof VersaORM) {
            throw new VersaORMException('No ORM instance available for schema inspection', 'NO_ORM_INSTANCE');
        }

        try {
            $uniqueKeys = [];

            // Primero intentar usar el método schema si está disponible
            try {
                $result = $orm->schema('unique_keys', $this->table);
                if (is_array($result) && isset($result['unique_keys'])) {
                    return $result['unique_keys'];
                }
            } catch (Exception) {
                // Si falla, continuar con detección directa
            }

            // Detectar índices únicos usando consultas SQL nativas según el driver
            $config = $orm->getConfig();
            $driverValue = $config['driver'] ?? 'mysql';
            $driver = strtolower(is_string($driverValue) ? $driverValue : 'mysql');

            if ($driver === 'sqlite') {
                // Para SQLite, usar PRAGMA index_list y PRAGMA index_info
                $indexes = $orm->exec("PRAGMA index_list({$this->table})");

                if (is_array($indexes)) {
                    foreach ($indexes as $index) {
                        // Verificar si el índice es único (unique = 1)
                        if (
                            !(
                                isset($index['unique'])
                                && $index['unique'] === 1
                                && isset($index['name'])
                                && is_string($index['name'])
                            )
                        ) {
                            continue;
                        }

                        $indexName = $index['name'];
                        $indexInfo = $orm->exec("PRAGMA index_info({$indexName})");

                        if (is_array($indexInfo)) {
                            foreach ($indexInfo as $col) {
                                if (!isset($col['name']) || !is_string($col['name'])) {
                                    continue;
                                }

                                $uniqueKeys[] = $col['name'];
                            }
                        }
                    }
                }
            } elseif ($driver === 'mysql' || $driver === 'mariadb') {
                // Para MySQL/MariaDB
                $sql = "SHOW INDEX FROM `{$this->table}` WHERE Non_unique = 0";
                $indexes = $orm->exec($sql);

                if (is_array($indexes)) {
                    foreach ($indexes as $index) {
                        if (
                            !(
                                isset($index['Column_name'])
                                && is_string($index['Column_name'])
                                && $index['Key_name'] !== 'PRIMARY'
                            )
                        ) {
                            continue;
                        }

                        $uniqueKeys[] = $index['Column_name'];
                    }
                }
            } elseif ($driver === 'postgresql' || $driver === 'pgsql') {
                // Para PostgreSQL
                $sql = "SELECT a.attname
                        FROM pg_index i
                        JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey)
                        WHERE i.indrelid = '{$this->table}'::regclass
                        AND i.indisunique = true
                        AND i.indisprimary = false";
                $indexes = $orm->exec($sql);

                if (is_array($indexes)) {
                    foreach ($indexes as $index) {
                        if (!isset($index['attname']) || !is_string($index['attname'])) {
                            continue;
                        }

                        $uniqueKeys[] = $index['attname'];
                    }
                }
            }

            if (!empty($uniqueKeys)) {
                return array_values(array_unique($uniqueKeys));
            }

            // Fallback: buscar columnas comunes que suelen ser únicas
            $commonUniqueColumns = ['email', 'username', 'slug', 'code', 'sku'];
            $detectedKeys = [];

            foreach ($commonUniqueColumns as $column) {
                if (!isset($this->attributes[$column])) {
                    continue;
                }

                $detectedKeys[] = $column;
            }

            return $detectedKeys;
        } catch (Exception) {
            // Si falla, devolver claves comunes como fallback
            return ['id'];
        }
    }

    /**
     * Upsert inteligente - Auto-detecta claves únicas y realiza upsert.
     *
     * @param array<int, string>|null $updateColumns Columnas a actualizar (opcional)
     *
     * @throws VersaORMException Si no se pueden detectar claves únicas
     *
     * @return array<string, mixed> Información sobre la operación realizada
     */
    public function smartUpsert(?array $updateColumns = null): array
    {
        $uniqueKeys = $this->getUniqueKeys();

        if ($uniqueKeys === []) {
            throw new VersaORMException(
                'Cannot perform smart upsert: no unique keys detected in table schema',
                'NO_UNIQUE_KEYS_DETECTED',
            );
        }

        return $this->upsert($uniqueKeys, $updateColumns ?? []);
    }

    /**
     * Eliminar el registro del modelo en la base de datos.
     */
    final public function trash(): void
    {
        $this->assertSafeModelTable();

        if (!isset($this->attributes['id'])) {
            throw new Exception('Cannot delete without an ID');
        }

        // Evento: deleting (antes de eliminar)
        if (!$this->fireEvent('deleting')) {
            return;
        }

        $orm = $this->orm ?? self::$ormInstance;
        if (!$orm instanceof VersaORM) {
            throw new Exception('No ORM instance available for trash operation');
        }

        $sql = "DELETE FROM {$this->table} WHERE id = ?";
        $orm->exec($sql, [$this->attributes['id']]);

        // Evento: deleted (después de eliminar)
        $this->fireEvent('deleted');

        // Limpiar los atributos ya que el registro fue eliminado
        $this->attributes = [];
    }

    /**
     * Crear una nueva instancia del modelo y rellenarla con atributos seguros.
     *
     * @param array<string, mixed> $attributes
     */
    final public static function create(array $attributes): static
    {
        /**
         * @var static $instance
         */
        $instance = new static('', self::$ormInstance);
        assert($instance instanceof static);
        $instance->fill($attributes);

        return $instance;
    }

    /**
     * Actualizar el modelo con nuevos atributos respetando Mass Assignment.
     *
     * @param array<string, mixed> $attributes
     *
     * @throws VersaORMException
     */
    final public function update(array $attributes): self
    {
        $this->fill($attributes);
        $this->store();

        return $this;
    }

    /**
     * Obtener todos los atributos que pueden ser rellenados masivamente.
     *
     * @return array<string>
     */
    public function getFillable(): array
    {
        return $this->fillable;
    }

    /**
     * Obtener todos los atributos protegidos contra mass assignment.
     *
     * @return array<string>
     */
    public function getGuarded(): array
    {
        return $this->guarded;
    }

    /**
     * Determinar si un atributo puede ser rellenado masivamente.
     */
    public function isFillable(string $key): bool
    {
        // Si fillable tiene valores, solo esos campos son permitidos
        if ($this->fillable !== []) {
            return in_array($key, $this->fillable, true);
        }

        // Si fillable está vacío, verificar que no esté en guarded
        if (in_array('*', $this->guarded, true)) {
            return false; // Todos están protegidos
        }

        return !in_array($key, $this->guarded, true);
    }

    /**
     * Determinar si un atributo está protegido contra mass assignment.
     */
    public function isGuarded(string $key): bool
    {
        return !$this->isFillable($key);
    }

    /**
     * Obtiene el valor de un atributo del modelo (valor crudo).
     *
     * @return mixed|null
     */
    public function getAttribute(string $key)
    {
        return $this->attributes[$key] ?? null;
    }

    /**
     * Exportar el modelo a un array.
     *
     * @return array<string, mixed>
     */
    public function export(): array
    {
        // Obtener los datos del modelo casteados
        $data = $this->getDataCasted();

        // Incluir relaciones cargadas si existen
        if (!empty($this->relations)) {
            foreach ($this->relations as $relationName => $relationData) {
                $data[$relationName] = $relationData;
            }
        }

        return $data;
    }

    /**
     * Exportar una colección de modelos a un array de arrays.
     *
     * @param array<self> $models Array de instancias de Model
     *
     * @return array<int, array<string, mixed>>
     */
    public static function exportAll(array $models): array
    {
        $exported = [];

        foreach ($models as $model) {
            if (!$model instanceof self) {
                continue;
            }

            $exported[] = $model->export();
        }

        return $exported;
    }

    public function getForeignKey(): string
    {
        return $this->table . '_id';
    }

    public function getKeyName(): string
    {
        return 'id';
    }

    public function newQuery(): QueryBuilder
    {
        $ormInstance = $this->orm ?? self::$ormInstance;
        $config = null;

        if ($ormInstance instanceof VersaORM) {
            $config = $ormInstance->getConfig();
        } elseif (is_array($ormInstance)) {
            $config = $ormInstance;
        }

        if ($config === null) {
            throw new Exception('ORM configuration not found.');
        }

        // Reuse existing ORM instance when possible to preserve connection state
        if ($ormInstance instanceof VersaORM) {
            return $ormInstance->table($this->table, static::class);
        }

        return (new VersaORM($config))->table($this->table, static::class);
    }

    /**
     * Obtiene el nombre de la tabla.
     */
    public function getTable(): string
    {
        return $this->table;
    }

    /**
     * Atajo fluido para construir un QueryBuilder asociado a ESTE modelo (mantiene modelClass para casting).
     * Ejemplo: $this->query()->where('activo', true)->getAll();
     * Permite también sobrescribir tabla opcionalmente: $this->query('otra_tabla')->getAll();.
     */
    public function query(?string $table = null): QueryBuilder
    {
        $orm = $this->orm instanceof VersaORM ? $this->orm : self::orm();

        return $orm->table($table ?? $this->table, static::class);
    }

    /**
     * Devuelve el nombre de la tabla asociada al modelo.
     * Si la subclase define una propiedad estática $tableName, la usa; si no, infiere por convención.
     */
    /**
     * Variante estática para conveniencia cuando no se tiene instancia: UserModel::queryTable()->where(...).
     */
    public static function queryTable(?string $table = null): QueryBuilder
    {
        return self::orm()->table($table ?? static::tableName(), static::class);
    }

    /**
     * Obtiene todos los datos del modelo (atributos crudos).
     *
     * @return array<string, mixed>
     */
    public function getData(): array
    {
        return $this->attributes;
    }

    /**
     * Obtiene todos los datos del modelo con casting de tipos aplicado.
     * Usa la cache de casting para evitar re-casteos.
     *
     * @return array<string, mixed>
     */
    public function getDataCasted(): array
    {
        $data = [];

        foreach ($this->attributes as $key => $value) {
            // Usar el accesor __get() para obtener el valor casteado
            // (que implementa lazy casting + caching)
            $data[$key] = $this->__get($key);
        }

        return $data;
    }

    /**
     * Resuelve el nombre de tabla para el modelo actual.
     *
     * Prioridad:
     * 1. `static::$tableName` si está declarado en la subclase.
     * 2. Inferencia automática desde el nombre de la clase (CamelCase → snake_case plural).
     *    Ejemplo: `UserProfile` → `user_profiles`, `User` → `users`.
     */
    protected static function resolveTable(): string
    {
        if (static::$tableName !== '') {
            return static::$tableName;
        }

        // Auto-inferir: UserProfile -> user_profiles
        $shortName = (new ReflectionClass(static::class))->getShortName();
        $snake = strtolower(preg_replace('/(?<!^)[A-Z]/', '_$0', $shortName) ?? $shortName);

        return $snake . 's';
    }

    /**
     * Crea un nuevo modelo vacío (método estático).
     *
     * Cuando se llama desde una subclase tipada, el parámetro `$table` es opcional
     * y se resuelve automáticamente usando `static::resolveTable()`.
     *
     * @example
     *   // Genérico:
     *   $bean = VersaModel::dispense('users');
     *
     *   // Tipado (IDE detecta el tipo como User):
     *   $user = User::dispense();
     *   $user->name = 'John'; // ← el IDE conoce los campos via @property en User
     */
    public static function dispense(string $table = ''): static
    {
        if (!self::$ormInstance instanceof VersaORM) {
            throw new Exception('No ORM instance available. Call Model::setORM() first.');
        }

        $orm = self::$ormInstance;
        $tableName = $table !== '' ? $table : static::resolveTable();

        return new static($tableName, $orm);
    }

    /**
     * Cargar un modelo por ID (método estático).
     *
     * @param int|string $id
     */
    final public static function load(string $table, $id, string $pk = 'id'): ?static
    {
        if (!self::$ormInstance instanceof VersaORM) {
            throw new Exception('No ORM instance available. Call Model::setORM() first.');
        }

        $orm = self::$ormInstance;

        self::assertSafeSqlIdentifier($table, 'table');
        self::assertSafeSqlIdentifier($pk, 'primary key');

        try {
            $data = $orm->exec("SELECT * FROM {$table} WHERE {$pk} = ?", [$id]);

            if (!is_array($data) || $data === [] || !is_array($data[0])) {
                return null;
            }

            $model = new static($table, $orm);
            // Usar loadInstance para aplicar casting correctamente
            /** @var array<string, mixed> $rowData */
            $rowData = [];
            foreach ($data[0] as $k => $v) {
                $rowData[(string) $k] = $v;
            }
            $model->loadInstance($rowData);

            return $model;
        } catch (Exception) {
            return null;
        }
    }

    /**
     * Carga un modelo por ID usando la tabla inferida de la subclase (API limpia).
     *
     * Equivale a `load(static::resolveTable(), $id, $pk)` pero sin repetir el nombre de tabla.
     *
     * @param int|string $id
     *
     * @example
     *   $user = User::find(1);     // IDE detecta el tipo como ?User
     *   $user = User::find('abc', 'uuid'); // Con PK personalizada
     */
    final public static function find(int|string $id, string $pk = 'id'): ?static
    {
        return static::load(static::resolveTable(), $id, $pk);
    }

    /**
     * Crea una nueva instancia del modelo y la asocia a la ORM actual.
     */
    final public function dispenseInstance(string $table): static
    {
        return new static($table, $this->orm);
    }

    // ========== MÉTODOS GENERALES DE CONSULTA ==========

    /**
     * Cuenta registros en una tabla con condiciones opcionales.
     *
     * @param array<int, mixed> $bindings
     */
    public static function count(string $table, ?string $conditions = null, array $bindings = []): int
    {
        if (!self::$ormInstance instanceof VersaORM) {
            throw new Exception('No ORM instance available. Call VersaModel::setORM() first.');
        }
        $orm = self::$ormInstance;
        $sql = "SELECT COUNT(*) as count FROM {$table}";

        if ($conditions !== null && $conditions !== '' && $conditions !== '0') {
            $sql .= " WHERE {$conditions}";
        }
        $result = $orm->exec($sql, $bindings);

        if (is_array($result) && isset($result[0]) && is_array($result[0]) && isset($result[0]['count'])) {
            $countVal = $result[0]['count'];
            return is_numeric($countVal) ? (int) $countVal : 0;
        }

        return 0;
    }

    /**
     * Obtiene todos los registros de una tabla como array de arrays.
     * Nota: Devuelve datos sin casting. Para datos casteados, usar getModels() en su lugar.
     *
     * @param array<int, mixed> $bindings
     *
     * @return array<int, array<string, mixed>>
     */
    public static function getAll(string $sql, array $bindings = []): array
    {
        if (!self::$ormInstance instanceof VersaORM) {
            throw new Exception('No ORM instance available. Call VersaModel::setORM() first.');
        }
        $orm = self::$ormInstance;
        $result = $orm->exec($sql, $bindings);

        if (is_array($result)) {
            $filtered = [];
            foreach ($result as $row) {
                if (!is_array($row)) {
                    continue;
                }

                $stringKeyedRow = [];
                foreach ($row as $k => $v) {
                    $stringKeyedRow[(string) $k] = $v;
                }
                $filtered[] = $stringKeyedRow;
            }

            return $filtered;
        }

        return [];
    }

    /**
     * Obtiene una sola fila como array (sin casting).
     * Nota: Devuelve datos crudos. Para datos casteados, usar getModel() en su lugar.
     *
     * @param array<int, mixed> $bindings
     *
     * @return array<string, mixed>|null
     */
    public static function getRow(string $sql, array $bindings = []): ?array
    {
        if (!self::$ormInstance instanceof VersaORM) {
            throw new Exception('No ORM instance available. Call VersaModel::setORM() first.');
        }
        $orm = self::$ormInstance;
        $result = $orm->exec($sql, $bindings);

        if (is_array($result) && isset($result[0]) && is_array($result[0])) {
            $row = $result[0];
            $stringKeyedRow = [];
            foreach ($row as $k => $v) {
                $stringKeyedRow[(string) $k] = $v;
            }

            return $stringKeyedRow;
        }

        return null;
    }

    /**
     * Obtiene un solo valor de una consulta (sin casting).
     *
     * @param array<int, mixed> $bindings
     *
     * @return mixed
     */
    public static function getCell(string $sql, array $bindings = [])
    {
        if (!self::$ormInstance instanceof VersaORM) {
            throw new Exception('No ORM instance available. Call VersaModel::setORM() first.');
        }
        $orm = self::$ormInstance;
        $result = $orm->exec($sql, $bindings);

        if (is_array($result) && $result !== [] && is_array($result[0])) {
            $row = $result[0];

            return array_values($row)[0] ?? null;
        }

        return null;
    }

    // ========== MÉTODOS ACTIVERECORD ESTÁTICOS ==========
    /**
     * Busca un registro por ID y lo devuelve como modelo.
     */
    public static function findOne(string $table, mixed $id, string $pk = 'id'): ?self
    {
        if (!self::$ormInstance instanceof VersaORM) {
            throw new Exception('No ORM instance available. Call VersaModel::setORM() first.');
        }

        $orm = self::$ormInstance;

        self::assertSafeSqlIdentifier($table, 'table');
        self::assertSafeSqlIdentifier($pk, 'primary key');

        // Si $id es un arreglo asociativo se interpreta como condiciones columna=>valor
        if (is_array($id)) {
            $qb = $orm->table($table, static::class);

            foreach ($id as $col => $val) {
                // Solo columnas no vacías
                if (!(is_string($col) && $col !== '')) {
                    continue;
                }

                $qb->where($col, '=', $val);
            }

            $result = $qb->findOne();
        } else {
            $result = $orm->table($table, static::class)->where($pk, '=', $id)->findOne();
        }

        // Si el resultado es instancia de modelo pero no tiene atributos, intentar cargar los datos manualmente
        if ($result instanceof self && ($result->getData() === [] || !isset($result->getData()['id']))) {
            // Si $id es array, construir WHERE con la primera condición encontrada
            if (is_array($id) && $id !== []) {
                $firstKey = array_key_first($id);
                $firstVal = $id[$firstKey];

                if (is_string($firstKey)) {
                    self::assertSafeSqlIdentifier($firstKey, 'column');
                }

                $data = $orm->exec("SELECT * FROM {$table} WHERE {$firstKey} = ?", [$firstVal]);
            } else {
                $data = $orm->exec("SELECT * FROM {$table} WHERE {$pk} = ?", [$id]);
            }

            if (is_array($data) && $data !== [] && is_array($data[0])) {
                /** @var array<string, mixed> $rowData */
                $rowData = [];
                foreach ($data[0] as $k => $v) {
                    $rowData[(string) $k] = $v;
                }
                $result->loadInstance($rowData);
            }
        }

        return $result;
    }

    /**
     * Busca registros con condiciones y los devuelve como array de modelos.
     *
     * @param array<int, mixed> $bindings
     *
     * @return array<int, self>
     */
    public static function findAll(string $table, ?string $conditions = null, array $bindings = []): array
    {
        if (!self::$ormInstance instanceof VersaORM) {
            throw new Exception('No ORM instance available. Call VersaModel::setORM() first.');
        }

        $orm = self::$ormInstance;
        $queryBuilder = $orm->table($table, static::class);

        if ($conditions !== null && $conditions !== '' && $conditions !== '0') {
            // Intenta analizar condiciones simples como "columna operador ?"
            // Esto evita usar whereRaw para casos simples, lo que es más seguro y predecible.
            $simpleConditionPattern = '/^\s*([a-zA-Z0-9_\.]+)\s*(=|!=|<>|>|<|>=|<=|LIKE)\s*\?\s*$/';

            if (count($bindings) === 1 && preg_match($simpleConditionPattern, $conditions, $matches)) {
                $column = $matches[1];
                $operator = $matches[2];
                $queryBuilder->where($column, $operator, $bindings[0]);
            } else {
                // Si no es una condición simple, recurre a whereRaw como antes.
                $queryBuilder->whereRaw($conditions, $bindings);
            }
        }

        return $queryBuilder->findAll();
    }

    /**
     * Procesa registros en lotes para manejar grandes conjuntos de datos.
     *
     * @param string $table nombre de la tabla
     * @param callable $callback función a ejecutar por cada lote de modelos
     * @param int $batchSize tamaño de cada lote
     * @param string|null $conditions condiciones SQL opcionales
     * @param array<mixed> $bindings bindings para las condiciones
     * @param string $orderBy campo para ordenar los resultados (importante para la paginación)
     */
    public static function findInBatches(
        string $table,
        callable $callback,
        int $batchSize = 1000,
        ?string $conditions = null,
        array $bindings = [],
        string $orderBy = 'id',
    ): void {
        if (!self::$ormInstance instanceof VersaORM) {
            throw new Exception('No ORM instance available. Call VersaModel::setORM() first.');
        }

        $orm = self::$ormInstance;

        // Paginación por clave (keyset) en vez de OFFSET. Con OFFSET la base de datos
        // re-escanea y descarta $offset filas en cada lote, así que el coste total es
        // O(n²/batchSize): sobre un millón de filas, la última página escaneaba el millón.
        // Requiere que $orderBy sea una columna creciente y única (por defecto 'id').
        $lastSeen = null;

        while (true) {
            $query = $orm->table($table, static::class)->orderBy($orderBy)->limit($batchSize);

            if ($lastSeen !== null) {
                $query->where($orderBy, '>', $lastSeen);
            }

            if (is_string($conditions) && trim($conditions) !== '') {
                $query->whereRaw($conditions, $bindings);
            }

            $models = $query->findAll();

            if (count($models) < 1) {
                break;
            }

            $callback($models);

            if ($batchSize > 0 && count($models) < $batchSize) {
                break;
            }
            $lastModel = $models[count($models) - 1];
            $next = $lastModel->getAttribute($orderBy);

            if ($next === null) {
                // Sin cursor no se puede avanzar sin arriesgar un bucle infinito.
                break;
            }
            $lastSeen = $next;
        }
    }

    /**
     * Guarda un modelo (método estático de conveniencia).
     */
    public static function storeModel(self $model): int|string|null
    {
        return $model->store();
    }

    /**
     * Guarda múltiples modelos en una sola operación lógica.
     * Recorre cada modelo y ejecuta store() acumulando los IDs retornados.
     * Si ocurre una excepción en medio del proceso se lanza y no se intenta continuar.
     * NOTA: Actualmente no se agrupa en una única transacción SQL (el núcleo Rust gestiona
     * las operaciones individuales). Futuro: optimizar usando insertMany cuando todos los
     * modelos sean nuevos y de la misma tabla.
     *
     * @param array<int,self> $models
     *
     * @throws VersaORMException
     *
     * @return array<int,int|string|null> IDs devueltos por cada store() en orden
     */
    public static function storeAll(array $models): array
    {
        if ($models === []) {
            return [];
        }

        foreach ($models as $i => $m) {
            if ($m instanceof self) {
                continue;
            }

            throw new VersaORMException('storeAll expects an array of VersaModel instances at index ' . $i);
        }
        // Detectar si todos son nuevos (sin PK) y de la misma tabla para intentar optimización insertMany
        /** @var self $first */
        $first = $models[0];
        $sameTable = true;
        $allNew = true;
        $table = $first->getTable();
        $pk = 'id'; // Asumimos 'id' como PK estándar (futuro: detectar dinámicamente)

        foreach ($models as $m) {
            if ($m->getTable() !== $table) {
                $sameTable = false;
                break;
            }
            if (isset($m->$pk)) {
                $allNew = false; // ya persistido
            }
        }

        // Si cumple condiciones usar insertMany para reducir viajes
        if ($sameTable && $allNew) {
            try {
                $records = [];
                foreach ($models as $m) {
                    $raw = $m->getData();
                    // Preparar cada valor para la base de datos (DateTime -> string, json, bool -> int, etc.)
                    $prepared = [];
                    foreach ($raw as $k => $v) {
                        if ($k === 'id') {
                            continue; // no enviar id para insertMany
                        }
                        // Usar el método privado prepareValueForDatabase disponible en la clase
                        $prepared[$k] = $m->prepareValueForDatabase($k, $v);
                    }
                    $records[] = $prepared;
                }
                $qb = self::orm()->table($table, static::class);
                $result = $qb->insertMany($records); // ahora puede devolver inserted_ids
                $insertedIdsRaw = $result['inserted_ids'] ?? [];
                if (is_array($insertedIdsRaw) && count($insertedIdsRaw) === count($models)) {
                    /** @var array<int, int|string|null> $insertedIds */
                    $insertedIds = $insertedIdsRaw;
                    foreach ($models as $idx => $m) {
                        $m->id = $insertedIds[$idx];
                    }

                    return $insertedIds;
                }
                // Fallback: obtener IDs individuales (update no cambia datos)
                $fallbackIds = [];
                foreach ($models as $m) {
                    $fallbackIds[] = $m->store();
                }

                return $fallbackIds;
            } catch (Throwable $e) {
                // Fallback completo a inserciones individuales
            }
        }

        // Fallback general: insert/update uno a uno
        $ids = [];
        foreach ($models as $model) {
            $ids[] = $model->store();
        }

        return $ids;
    }

    /**
     * Elimina un modelo (método estático de conveniencia).
     */
    public static function trashModel(self $model): void
    {
        $model->trash();
    }

    /**
     * Elimina múltiples modelos de la base de datos.
     *
     * @param array<int,self> $models
     *
     * @throws VersaORMException
     */
    public static function trashAll(array $models): void
    {
        if ($models === []) {
            return;
        }
        foreach ($models as $i => $m) {
            if (!$m instanceof self) {
                throw new VersaORMException('trashAll espera un array de VersaModel en el índice ' . $i);
            }
            $m->trash();
        }
    }

    /**
     * Obtiene la instancia del ORM para uso en traits.
     *
     * @return array<string, mixed>|VersaORM|null
     */
    public function getOrm()
    {
        return $this->orm;
    }

    /**
     * Crea una nueva instancia del modelo con datos actualizados desde la base de datos.
     *
     * @param string $primaryKey Nombre de la clave primaria (default: 'id')
     *
     * @throws VersaORMException Si no se puede recargar el modelo
     *
     * @return static Nueva instancia del modelo con datos actualizados
     */
    public function fresh(string $primaryKey = 'id'): static
    {
        // Verificar que tenemos una instancia de ORM disponible
        $orm = $this->orm ?? self::$ormInstance;
        if (!$orm instanceof VersaORM) {
            throw new VersaORMException('No ORM instance available for fresh operation', 'NO_ORM_INSTANCE');
        }

        // Verificar que el modelo tiene un ID para recargar
        $currentId = $this->getAttribute($primaryKey);
        if ($currentId === null) {
            throw new VersaORMException('Cannot create fresh model without primary key value', 'NO_PRIMARY_KEY_VALUE');
        }

        // Crear nueva instancia usando findOne
        $freshModel = static::findOne($this->table, $currentId, $primaryKey);

        if ($freshModel === null) {
            throw new VersaORMException('Model not found in database during fresh operation', 'MODEL_NOT_FOUND');
        }

        /** @phpstan-return static */
        /** @var static */
        return $freshModel;
    }

    /**
     * Limpia todos los registros estáticos para prevenir memory leaks.
     * Útil para procesos de larga duración y tests.
     */
    public static function clearStaticRegistries(): void
    {
        self::$eventListeners = [];
        self::$ormInstance = null;

        // Si el trait HasStrongTyping está disponible, limpiar sus registros también
        // @phpstan-ignore-next-line (method_exists is used for trait method check)
        if (method_exists(static::class, 'clearTypeConverters')) {
            static::clearTypeConverters();
        }
    }

    /**
     * Disparar un evento y ejecutar listeners y métodos mágicos.
     *
     * @return bool true si la operación puede continuar, false si se cancela
     */
    /**
     * Disparar un evento y ejecutar listeners y métodos mágicos.
     *
     * @param array<string, mixed> $context
     *
     * @return bool true si la operación puede continuar, false si se cancela
     */
    protected function fireEvent(string $event, array $context = []): bool
    {
        $origRaw = $context['original'] ?? [];
        $orig = is_array($origRaw) ? $origRaw : [];
        $changRaw = $context['changes'] ?? [];
        $chang = is_array($changRaw) ? $changRaw : [];
        $modelEvent = new ModelEvent($this, $orig, $chang);
        // Listeners registrados
        $listeners = static::$eventListeners[$event] ?? [];
        foreach ($listeners as $listener) {
            $listener($this, $modelEvent);
            if ($modelEvent->cancel) {
                return false;
            }
        }
        // Métodos mágicos: beforeCreate, afterSave, etc.
        $magicMethod = static::eventToMagicMethod($event);
        if (method_exists($this, $magicMethod)) {
            /** @phpstan-ignore-next-line */
            $this->$magicMethod();
            if ($modelEvent->cancel) {
                return false;
            }
        }

        return !$modelEvent->cancel;
    }

    /**
     * Convierte nombre de evento a método mágico.
     */
    protected static function eventToMagicMethod(string $event): string
    {
        $map = [
            'creating' => 'beforeCreate',
            'created' => 'afterCreate',
            'updating' => 'beforeUpdate',
            'updated' => 'afterUpdate',
            'deleting' => 'beforeDelete',
            'deleted' => 'afterDelete',
            'retrieved' => 'afterRetrieve',
            'saving' => 'beforeSave',
            'saved' => 'afterSave',
        ];

        return $map[$event] ?? '';
    }

    /** Acceso desde instancia ($this->orm / $this->db). */
    protected function getOrmInstance(): VersaORM
    {
        return self::orm();
    }

    /**
     * Filtra atributos basándose en las reglas de Mass Assignment.
     *
     * @param array<string, mixed> $attributes
     *
     * @throws VersaORMException
     *
     * @return array<string, mixed>
     */
    protected function filterFillableAttributes(array $attributes): array
    {
        // Si $fillable está definido y no está vacío, usar solo esos campos
        if (count($this->fillable) > 0) {
            $filtered = [];

            foreach ($attributes as $key => $value) {
                if (in_array($key, $this->fillable, true)) {
                    $filtered[$key] = $value;
                } else {
                    throw new VersaORMException(
                        "Field '{$key}' is not fillable. Add it to the \$fillable array in your model or remove it from mass assignment.",
                        'MASS_ASSIGNMENT_ERROR',
                        null,
                        [],
                        ['field' => $key, 'fillable' => $this->fillable],
                    );
                }
            }

            return $filtered;
        }

        // Si $fillable está vacío, usar $guarded para excluir campos
        if (in_array('*', $this->guarded, true)) {
            // Si guarded contiene '*', todos los campos están protegidos por defecto
            throw new VersaORMException(
                "Mass assignment is not allowed. Define \$fillable fields in your model or remove '*' from \$guarded.",
                'MASS_ASSIGNMENT_BLOCKED',
                null,
                [],
                ['guarded' => $this->guarded, 'attempted_fields' => array_keys($attributes)],
            );
        }

        // Filtrar campos que no están en $guarded
        $filtered = [];

        foreach ($attributes as $key => $value) {
            if (!in_array($key, $this->guarded, true)) {
                $filtered[$key] = $value;
            } else {
                throw new VersaORMException(
                    "Field '{$key}' is guarded against mass assignment.",
                    'GUARDED_FIELD_ERROR',
                    null,
                    [],
                    ['field' => $key, 'guarded' => $this->guarded],
                );
            }
        }

        return $filtered;
    }

    /**
     * Valida contra el esquema de la base de datos (usando metadatos del CLI Rust).
     *
     * @return array<string>
     */
    protected function validateAgainstSchema(): array
    {
        $errors = [];

        try {
            // Obtener el esquema de validación desde Rust
            /**
             * @var array<string, array{
             *   is_required: bool,
             *   is_nullable: bool,
             *   is_auto_increment: bool,
             *   max_length: int|string|null,
             *   data_type: string,
             *   validation_rules: array<int,string>
             * }> $validationSchema
             */
            $validationSchema = $this->getTableValidationSchema();

            if (count($validationSchema) < 1) {
                // Si no podemos obtener el esquema, usar validaciones básicas
                return $this->basicSchemaValidation();
            }

            // Validar cada campo del modelo contra el esquema
            foreach ($this->attributes as $field => $value) {
                if (!isset($validationSchema[$field])) {
                    continue; // Campo no existe en el esquema
                }

                $columnSchema = $validationSchema[$field];
                $fieldErrors = $this->validateFieldAgainstSchema($field, $value, $columnSchema);
                $errors = array_merge($errors, $fieldErrors);
            }

            // Validar campos requeridos que no están presentes
            foreach ($validationSchema as $fieldName => $columnSchema) {
                if (
                    !(
                        ($columnSchema['is_required'] ?? false)
                        && !isset($this->attributes[$fieldName])
                        && !($columnSchema['is_auto_increment'] ?? false)
                    )
                ) {
                    continue;
                }

                $errors[] = "The {$fieldName} field is required.";
            }
        } catch (VersaORMException) {
            // En caso de error al obtener el esquema, usar validación básica
            return $this->basicSchemaValidation();
        }

        return $errors;
    }

    /**
     * Obtiene el esquema de validación desde Rust.
     *
     * @throws VersaORMException
     *
     * @return array<string, array<string, mixed>>
     */
    protected function getTableValidationSchema(): array
    {
        $orm = $this->orm ?? self::$ormInstance;

        if (!$orm instanceof VersaORM) {
            throw new VersaORMException('No ORM instance available for schema validation');
        }

        try {
            // Llamar al esquema del CLI de Rust para obtener metadatos de la tabla
            $result = $orm->schema('columns', $this->table);

            if (is_array($result) && $result !== []) {
                /** @var array<array<string, mixed>> $result */
                return $this->processSchemaToValidationRules($result);
            }
        } catch (Exception) {
            // Si hay error al obtener el esquema, usar validación básica en silencio
            // Esto permite que la aplicación funcione incluso si el CLI Rust no está disponible
            return [];
        }

        return [];
    }

    /**
     * Procesa el esquema de columnas de Rust y lo convierte a reglas de validación.
     *
     * @param array<array<string, mixed>> $schemaColumns
     *
     * @return array<string, array<string, mixed>>
     */
    protected function processSchemaToValidationRules(array $schemaColumns): array
    {
        /** @var array<string, array{
         *   is_required: bool,
         *   is_nullable: bool,
         *   is_auto_increment: bool,
         *   max_length: int|string|null,
         *   data_type: string,
         *   validation_rules: array<int,string>
         * }> $validationSchema
         */
        $validationSchema = [];

        foreach ($schemaColumns as $column) {
            if (!isset($column['column_name'])) {
                continue;
            }

            $columnIdRaw = $column['column_name'] ?? '';
            $columnName = is_string($columnIdRaw)
                ? $columnIdRaw
                : (is_numeric($columnIdRaw) ? (string) $columnIdRaw : 'unknown');
            $dataTypeRaw = $column['data_type'] ?? '';
            $dataType = strtolower(
                is_string($dataTypeRaw) ? $dataTypeRaw : (is_numeric($dataTypeRaw) ? (string) $dataTypeRaw : ''),
            );
            $isNullableRaw = $column['is_nullable'] ?? 'YES';
            $isNullableValue = is_string($isNullableRaw)
                ? $isNullableRaw
                : (is_numeric($isNullableRaw) ? (string) $isNullableRaw : 'YES');
            $isNullable = $isNullableValue === 'YES';
            $maxLength = $column['character_maximum_length'] ?? null;
            $extraRaw = $column['extra'] ?? '';
            $extra = is_string($extraRaw) ? $extraRaw : (is_numeric($extraRaw) ? (string) $extraRaw : '');
            $isAutoIncrement = $extra === 'auto_increment';
            $isRequired = !$isNullable && ($column['column_default'] ?? null) === null && !$isAutoIncrement;

            $validationRules = [];

            // Reglas basadas en el tipo de datos
            if ((str_contains($dataType, 'varchar') || str_contains($dataType, 'char')) && is_numeric($maxLength)) {
                $maxLengthStr = (string) $maxLength;
                $validationRules[] = "max:{$maxLengthStr}";
            }

            // Para campos INTEGER que representan boolean, verificar si hay un tipo PHP definido como boolean
            $propertyTypes = static::getPropertyTypes();
            $phpType = $propertyTypes[$columnName]['type'] ?? null;

            if (str_contains($dataType, 'int') && ($phpType === 'boolean' || $phpType === 'bool')) {
                // No agregar regla 'numeric' para campos boolean (aplica a TINYINT, INTEGER, etc.)
            } elseif (str_contains($dataType, 'int')) {
                $validationRules[] = 'numeric';
            }

            if (
                str_contains($dataType, 'decimal')
                || str_contains($dataType, 'float')
                || str_contains($dataType, 'double')
            ) {
                $validationRules[] = 'numeric';
            }

            // Agregar validación de email para campos que contienen 'email' en el nombre
            if (str_contains($columnName, 'email')) {
                $validationRules[] = 'email';
            }

            // Si es requerido, agregar la regla required
            if ($isRequired) {
                $validationRules[] = 'required';
            }

            $validationSchema[$columnName] = [
                'is_required' => $isRequired,
                'is_nullable' => $isNullable,
                'is_auto_increment' => $isAutoIncrement,
                'max_length' => $maxLength,
                'data_type' => $dataType,
                'validation_rules' => $validationRules,
            ];
        }

        return $validationSchema;
    }

    /**
     * Valida un campo específico contra su esquema de columna.
     *
     * @param array<string, mixed> $columnSchema
     *
     * @return array<string>
     */
    protected function validateFieldAgainstSchema(string $field, mixed $value, array $columnSchema): array
    {
        $errors = [];

        // Validar si el campo es requerido
        if (($columnSchema['is_required'] ?? false) && ($value === null || $value === '')) {
            $errors[] = "The {$field} field is required.";

            return $errors; // No validar más si está vacío y es requerido
        }

        // Si el valor es null y la columna lo permite, no validar más
        if ($value === null && (bool) ($columnSchema['is_nullable'] ?? false)) {
            return $errors;
        }
        // Max length validation (no aplicar para tipos fecha/hora ya que la "precision"
        // puede haber sido confundida con character_maximum_length por algunos drivers)
        $dataTypeRaw = $columnSchema['data_type'] ?? '';
        $dataType = strtolower(
            is_string($dataTypeRaw) ? $dataTypeRaw : (is_numeric($dataTypeRaw) ? (string) $dataTypeRaw : ''),
        );
        $isDateTimeType = in_array($dataType, ['datetime', 'timestamp', 'date', 'time'], true);

        if (
            !$isDateTimeType
            && isset($columnSchema['max_length'])
            && is_numeric($columnSchema['max_length'])
            && (int) $columnSchema['max_length'] > 0
            && is_string($value)
            && strlen($value) > (int) $columnSchema['max_length']
        ) {
            $maxLength = (int) $columnSchema['max_length'];
            $errors[] = "The {$field} may not be greater than {$maxLength} characters.";
        }
        $propertyTypes = static::getPropertyTypes();
        $phpType = $propertyTypes[$field]['type'] ?? null;
        if ($phpType) {
            switch ($phpType) {
                case 'boolean':
                case 'bool':
                    // Para boolean, aceptar bool, 0, 1, "0", "1", "true", "false"
                    if (!is_bool($value) && !in_array($value, [0, 1, '0', '1', 'true', 'false', true, false], true)) {
                        $errors[] = "The {$field} must be a boolean value.";
                    }
                    break;

                case 'integer':
                case 'int':
                    // Accept integers (including PHP_INT_MAX) and numeric strings that represent integers
                    if (is_int($value)) {
                        // Already an integer, all good
                        break;
                    }
                    if (is_numeric($value) && (float) $value === floor((float) $value)) {
                        // Numeric value that represents an integer (handles large integers as strings)
                        break;
                    }
                    $errors[] = "The {$field} must be an integer.";
                    break;
                case 'float':
                case 'double':
                case 'decimal':
                    // Aceptar cualquier valor numérico (int, float, string numérico)
                    if (!is_numeric($value)) {
                        $errors[] = "The {$field} must be a number.";
                    }
                    break;
                case 'string':
                    if (!is_string($value)) {
                        $errors[] = "The {$field} must be a string.";
                    }
                    break;

                case 'datetime':
                case 'date':
                case 'timestamp':
                    if (!($value instanceof DateTime || $value instanceof DateTimeInterface || is_string($value))) {
                        $errors[] = "The {$field} must be a valid date.";
                    }
                    break;
            }
        } else {
            // Fallback: usar tipo de base de datos solo si no hay tipo PHP definido
            $dataTypeRaw = $columnSchema['data_type'] ?? '';
            $dataType = strtolower(
                is_string($dataTypeRaw) ? $dataTypeRaw : (is_numeric($dataTypeRaw) ? (string) $dataTypeRaw : ''),
            );

            // Caso especial: TINYINT debería tratarse como boolean por defecto
            if ($dataType === 'tinyint') {
                if (!is_bool($value) && !in_array($value, [0, 1, '0', '1', 'true', 'false', true, false], true)) {
                    $errors[] = "The {$field} must be a boolean value.";
                }
            } elseif (str_contains($dataType, 'int')) {
                // Accept integers (including PHP_INT_MAX) and numeric strings that represent integers
                if (is_int($value)) {
                    // Already an integer, all good
                } elseif (is_numeric($value) && (float) $value === floor((float) $value)) {
                    // Numeric value that represents an integer (handles large integers as strings)
                } else {
                    $errors[] = "The {$field} must be an integer.";
                }
            } elseif (str_contains($dataType, 'decimal') || str_contains($dataType, 'float')) {
                if (!is_numeric($value)) {
                    $errors[] = "The {$field} must be a number.";
                }
            }
        }
        // Custom validation rules
        if (
            isset($columnSchema['validation_rules'])
            && is_array($columnSchema['validation_rules'])
            && $columnSchema['validation_rules'] !== []
        ) {
            foreach ($columnSchema['validation_rules'] as $rule) {
                if (!($rule === 'email' && is_string($value) && !filter_var($value, FILTER_VALIDATE_EMAIL))) {
                    continue;
                }

                $errors[] = "The {$field} must be a valid email address.";

                // Add more rules as needed
            }
        }

        return $errors;
    }

    /**
     * Validación básica cuando no se puede obtener el esquema.
     *
     * @return array<string>
     */
    protected function basicSchemaValidation(): array
    {
        $errors = [];
        foreach ($this->attributes as $field => $value) {
            // Validación básica de campos vacío vs NULL
            // Campos comunes que suelen ser auto-increment o tienen valores por defecto
            if (($value === '' || $value === null) && !in_array($field, ['id', 'created_at', 'updated_at'], true)) {
                continue;
            }

            continue;
        }

        return $errors;
    }

    /**
     * Valida usando reglas personalizadas definidas en el modelo.
     *
     * @return array<string>
     */
    protected function validateCustomRules(): array
    {
        $errors = [];
        foreach ($this->rules as $field => $rules) {
            $value = $this->attributes[$field] ?? null;
            foreach ($rules as $rule) {
                $error = $this->validateSingleRule($field, $value, $rule);
                if (is_string($error) && $error !== '') {
                    $errors[] = $error;
                }
            }
        }

        return $errors;
    }

    /**
     * Summary of isValidJson.
     */
    protected function isValidJson(mixed $value): bool
    {
        if (is_string($value)) {
            json_decode($value);

            return json_last_error() === JSON_ERROR_NONE;
        }

        return false;
    }

    protected function isValidDate(mixed $value): bool
    {
        if (!is_string($value) || $value === '') {
            return false;
        }
        // Intentar parsear como fecha
        $date = DateTime::createFromFormat('Y-m-d', $value);
        if ($date instanceof DateTime && $date->format('Y-m-d') === $value) {
            return true;
        }
        // Intentar otros formatos comunes
        $formats = ['Y-m-d H:i:s', 'd/m/Y', 'm/d/Y', 'Y/m/d'];
        foreach ($formats as $format) {
            $date = DateTime::createFromFormat($format, $value);
            if ($date instanceof DateTime) {
                return true;
            }
        }

        return false;
    }

    /**
     * Valida una sola regla contra un campo.
     */
    protected function validateSingleRule(string $field, mixed $value, string $rule): ?string
    {
        switch ($rule) {
            case 'required':
                if ($value === null || $value === '') {
                    return "The {$field} field is required.";
                }
                break;

            case 'email':
                if (filter_var($value, FILTER_VALIDATE_EMAIL) === false) {
                    return "The {$field} must be a valid email address.";
                }
                break;
            case 'url':
                if (filter_var($value, FILTER_VALIDATE_URL) === false) {
                    return "The {$field} must be a valid URL.";
                }
                break;
            case 'boolean':
                if (!is_bool($value) && !in_array($value, [0, 1, '0', '1', 'true', 'false'], true)) {
                    return "The {$field} must be a boolean.";
                }
                break;

            case 'alpha':
                if (!is_scalar($value) || preg_match('/^[a-zA-ZáéíóúÁÉÍÓÚñÑ\s]+$/', (string) $value) === 0) {
                    return "El {$field} solo puede contener letras.";
                }
                break;

            case 'alpha_num':
                if (!is_scalar($value) || preg_match('/^[a-zA-Z0-9áéíóúÁÉÍÓÚñÑ]+$/', (string) $value) === 0) {
                    return "El {$field} solo puede contener letras y números.";
                }
                break;

            case 'json':
                if (!$this->isValidJson($value)) {
                    return "El {$field} debe ser un JSON válido.";
                }
                break;

            case 'numeric':
                if (!is_numeric($value)) {
                    return "The {$field} must be numeric.";
                }
                break;
            case 'date':
                if (!$this->isValidDate($value)) {
                    return "El {$field} debe ser una fecha válida.";
                }
                break;

            case 'integer':
                if (!is_int($value) && (!is_string($value) || filter_var($value, FILTER_VALIDATE_INT) === false)) {
                    return "El {$field} debe ser un número entero.";
                }
                break;
            case 'uuid':
                if (!is_string($value) || !$this->isValidUuid($value)) {
                    return "El {$field} debe ser un UUID válido.";
                }
                break;

            case 'ip':
                if (!is_string($value) || filter_var($value, FILTER_VALIDATE_IP) === false) {
                    return "El {$field} debe ser una dirección IP válida.";
                }
                break;

            default:
                // Reglas con parámetros (ej: 'max:255', 'min:3')
                if (str_contains($rule, ':')) {
                    [$ruleName, $parameter] = explode(':', $rule, 2);

                    switch ($ruleName) {
                        case 'max':
                            if (is_string($value) && strlen($value) > (int) $parameter) {
                                return "The {$field} may not be greater than {$parameter} characters.";
                            }
                            break;

                        case 'min':
                            if (is_string($value) && strlen($value) < (int) $parameter) {
                                return "The {$field} must be at least {$parameter} characters.";
                            }
                            break;

                        case 'between':
                            [$min, $max] = explode(',', $parameter);
                            if (is_numeric($value) && ($value < $min || $value > $max)) {
                                return "El {$field} debe estar entre {$min} y {$max}.";
                            }
                            break;

                        case 'in':
                            $allowedValues = explode(',', $parameter);
                            if (!in_array($value, $allowedValues, true)) {
                                return "El {$field} debe ser uno de: " . implode(', ', $allowedValues);
                            }
                            break;

                        case 'not_in':
                            $disallowedValues = explode(',', $parameter);
                            if (in_array($value, $disallowedValues, true)) {
                                return "El {$field} no debe ser uno de: " . implode(', ', $disallowedValues);
                            }
                            break;
                        case 'regex':
                            // El patrón se interpolaba entre '/' sin escapar, así que una
                            // regla como 'regex:a/i' cambiaba los modificadores del regex.
                            // Se usa un delimitador que no puede aparecer sin escapar y se
                            // trata un patrón inválido como fallo de validación, no como
                            // warning silencioso de PHP.
                            $regexResult = is_scalar($value)
                                ? @preg_match('#' . str_replace('#', '\\#', $parameter) . '#', (string) $value)
                                : false;

                            if ($regexResult !== 1) {
                                return "El {$field} no tiene el formato correcto.";
                            }
                            break;

                        case 'digits':
                            if (!is_string($value) || preg_match('/^\d{' . $parameter . '}$/', $value) === 0) {
                                return "El {$field} debe tener exactamente {$parameter} dígitos.";
                            }
                            break;

                        case 'size':
                            if (is_string($value) && strlen($value) !== (int) $parameter) {
                                return "El {$field} debe tener exactamente {$parameter} caracteres.";
                            }
                            break;
                    }
                }
                break;
        }

        return null;
    }

    protected function getRelationName(): string
    {
        $class = new ReflectionClass($this);

        return strtolower($class->getShortName());
    }

    /**
     * Valida identificadores SQL simples usados por VersaModel (tabla/columna/PK).
     * Permite notación con punto (schema.table o table.column) siempre que cada segmento sea válido.
     */
    private static function isSafeSqlIdentifier(string $identifier): bool
    {
        $id = trim($identifier);
        if ($id === '' || $id === '0') {
            return false;
        }

        if (str_contains($id, ';') || str_contains($id, '--') || str_contains($id, '/*') || str_contains($id, '#')) {
            return false;
        }

        $parts = explode('.', $id);
        foreach ($parts as $p) {
            if (!($p === '' || preg_match('/^[a-zA-Z_]\w*$/', $p) !== 1)) {
                continue;
            }

            return false;
        }

        return true;
    }

    private function assertSafeModelTable(): void
    {
        if (!self::isSafeSqlIdentifier($this->table)) {
            throw new VersaORMException('Invalid or malicious table name detected: ' . $this->table, 'INVALID_TABLE');
        }
    }

    private static function assertSafeSqlIdentifier(string $identifier, string $kind): void
    {
        if (!self::isSafeSqlIdentifier($identifier)) {
            throw new VersaORMException(
                sprintf('Invalid or malicious %s name detected: %s', $kind, $identifier),
                'INVALID_IDENTIFIER',
            );
        }
    }

    /**
     * Prepara un valor para ser enviado a la base de datos.
     * Convierte objetos DateTime a string y maneja otros tipos especiales.
     * Esta función es lo opuesto a castToPhpType - convierte de PHP a formato DB.
     *
     * @param string $field Nombre del campo para aplicar casting específico
     * @param mixed $value Valor a preparar
     *
     * @return mixed
     */
    private function prepareValueForDatabase(string $field, mixed $value)
    {
        // Si el valor es null, mantenerlo como null
        if ($value === null) {
            return null;
        }

        // Obtener el tipo PHP definido para este campo
        $propertyTypes = static::getPropertyTypes();
        $fieldType = $propertyTypes[$field]['type'] ?? null;

        // Convertir según el tipo PHP definido
        if ($fieldType) {
            switch ($fieldType) {
                case 'boolean':
                case 'bool':
                    // Convertir boolean a int para la base de datos (TINYINT)
                    if (is_bool($value)) {
                        return $value ? 1 : 0;
                    }

                    // Si no es boolean, convertir string/numeric a int
                    if (is_numeric($value)) {
                        return (float) $value !== 0.0 ? 1 : 0;
                    }

                    $valStr = is_string($value) ? $value : '';
                    return in_array(strtolower($valStr), ['1', 'true', 'yes', 'on'], true) ? 1 : 0;

                case 'integer':
                case 'int':
                    return is_numeric($value) ? (int) $value : 0;

                case 'float':
                case 'double':
                case 'decimal':
                    return is_numeric($value) ? (float) $value : 0.0;

                case 'string':
                case 'uuid':
                    return is_scalar($value) ? (string) $value : '';

                case 'datetime':
                case 'date':
                case 'timestamp':
                    if ($value instanceof DateTime) {
                        // Preservar microssegundos para evitar colisiones en tests
                        return $value->format('Y-m-d H:i:s.u');
                    }

                    if ($value instanceof DateTimeInterface) {
                        return $value->format('Y-m-d H:i:s.u');
                    }

                    // Si es string, asumir que ya está en formato correcto
                    return $value;

                case 'json':
                case 'array':
                    if (is_array($value) || is_object($value)) {
                        return json_encode($value);
                    }

                    return $value;

                default:
                    // Para tipos no reconocidos, aplicar conversiones básicas
                    break;
            }
        }

        // Fallback: conversiones automáticas sin tipo específico
        if ($value instanceof DateTime) {
            return $value->format('Y-m-d H:i:s.u');
        }

        if ($value instanceof DateTimeInterface) {
            return $value->format('Y-m-d H:i:s.u');
        }

        if (is_bool($value)) {
            return $value ? 1 : 0;
        }

        if (is_array($value) || is_object($value)) {
            return json_encode($value);
        }

        return $value;
    }

    /**
     * Versión simplificada para compatibilidad hacia atrás.
     *
     * @return mixed
     */
    private function prepareValueForDatabaseSimple(mixed $value)
    {
        return $this->prepareValueForDatabase('unknown', $value);
    }

    /**
     * Crea una tabla base con una columna id si no existe.
     * Usada como fallback cuando no está en freeze y la tabla falta.
     */
    private function createBaseTableIfMissing(VersaORM $orm): void
    {
        try {
            $sql = "CREATE TABLE IF NOT EXISTS `{$this->table}` (id INTEGER PRIMARY KEY AUTOINCREMENT)";
            // Ajuste de sintaxis por driver
            $cfg = $orm->getConfig();
            $driverRaw = $cfg['driver'] ?? $cfg['database_type'] ?? 'mysql';
            $driver = strtolower(
                is_string($driverRaw) ? $driverRaw : (is_numeric($driverRaw) ? (string) $driverRaw : 'mysql'),
            );

            if ($driver === 'mysql' || $driver === 'mariadb') {
                $sql = "CREATE TABLE IF NOT EXISTS `{$this->table}` (id INT AUTO_INCREMENT PRIMARY KEY) ENGINE=InnoDB";
            } elseif ($driver === 'pgsql' || $driver === 'postgres' || $driver === 'postgresql') {
                $sql = "CREATE TABLE IF NOT EXISTS \"{$this->table}\" (id SERIAL PRIMARY KEY)";
            }
            $orm->exec($sql);
        } catch (Throwable) {
            // Silencioso: si no se puede crear, dejar que el flujo normal falle
        }
    }

    /**
     * Verifica que todas las columnas del modelo existan en la tabla.
     * Si el modo freeze está desactivado, crea automáticamente las columnas faltantes.
     * Esta funcionalidad emula el comportamiento de RedBeanPHP.
     *
     * @param VersaORM $orm Instancia del ORM
     *
     * @throws VersaORMException
     */
    private function ensureColumnsExist(VersaORM $orm): void
    {
        // Solo verificar si freeze está desactivado (tanto global como por modelo)
        $modelClass = static::class;
        $isGloballyFrozen = $orm->isFrozen();
        $isModelFrozen = $orm->isModelFrozen($modelClass);

        if ($isGloballyFrozen || $isModelFrozen) {
            // Modo freeze activo - no crear columnas automáticamente
            return;
        }

        try {
            // Obtener columnas existentes de la tabla
            $existingColumns = $orm->schema('columns', $this->table);

            if (!is_array($existingColumns)) {
                // Si no se puede obtener la información del esquema, continuar sin validar
                return;
            }

            // Extraer solo los nombres de las columnas
            $existingColumnNames = [];

            foreach ($existingColumns as $column) {
                if (!is_array($column)) {
                    if (is_scalar($column)) {
                        $existingColumnNames[] = strtolower((string) $column);
                    }
                    continue;
                }
                if (isset($column['name']) && is_string($column['name'])) {
                    // VersaORM devuelve 'name' como campo principal
                    $existingColumnNames[] = strtolower($column['name']);
                } elseif (isset($column['column_name']) && is_string($column['column_name'])) {
                    $existingColumnNames[] = strtolower($column['column_name']);
                } elseif (isset($column['Field']) && is_string($column['Field'])) {
                    // MySQL usa 'Field' en lugar de 'column_name'
                    $existingColumnNames[] = strtolower($column['Field']);
                }
            }

            // Verificar qué campos del modelo no existen en la tabla
            $missingColumns = [];

            foreach ($this->attributes as $fieldName => $value) {
                // Saltar únicamente la PK 'id' (permitimos created_at/updated_at si el modelo los usa)
                if ($fieldName === 'id') {
                    continue;
                }

                if (!in_array(strtolower($fieldName), $existingColumnNames, true)) {
                    $missingColumns[$fieldName] = $this->inferColumnType($value);
                }
            }

            // Crear columnas faltantes
            foreach ($missingColumns as $columnName => $columnType) {
                $this->createColumn($orm, $columnName, $columnType);
            }
        } catch (Exception $e) {
            // Si la tabla no existe, intentar crearla y continuar
            $msg = strtolower($e->getMessage());

            if (
                str_contains($msg, 'no such table')
                || str_contains($msg, "doesn't exist")
                || str_contains($msg, 'base table or view not found')
            ) {
                $this->createBaseTableIfMissing($orm);

                // Intentar nuevamente obtener columnas tras crear la tabla y crear las faltantes
                try {
                    $existingColumns = $orm->schema('columns', $this->table);

                    if (!is_array($existingColumns)) {
                        return;
                    }
                    $existingColumnNames = [];

                    foreach ($existingColumns as $column) {
                        if (!is_array($column)) {
                            if (is_scalar($column)) {
                                $existingColumnNames[] = strtolower((string) $column);
                            }
                            continue;
                        }
                        if (isset($column['name']) && is_string($column['name'])) {
                            $existingColumnNames[] = strtolower($column['name']);
                        } elseif (isset($column['column_name']) && is_string($column['column_name'])) {
                            $existingColumnNames[] = strtolower($column['column_name']);
                        } elseif (isset($column['Field']) && is_string($column['Field'])) {
                            $existingColumnNames[] = strtolower($column['Field']);
                        }
                    }
                    $missingColumns = [];

                    foreach ($this->attributes as $fieldName => $value) {
                        if ($fieldName === 'id') {
                            continue;
                        }

                        if (!in_array(strtolower($fieldName), $existingColumnNames, true)) {
                            $missingColumns[$fieldName] = $this->inferColumnType($value);
                        }
                    }

                    foreach ($missingColumns as $columnName => $columnType) {
                        $this->createColumn($orm, $columnName, $columnType);
                    }
                } catch (Throwable) {
                    return; // si aún falla, salir silenciosamente
                }
            }

            // Otros errores: loguear y continuar
            // No emitir logs aquí: el error se propaga/gestiona en niveles superiores.
        }
    }

    /**
     * Infiere el tipo de columna basado en el valor PHP.
     *
     * @param mixed $value Valor para inferir el tipo
     *
     * @return string Tipo de columna SQL
     */
    private function inferColumnType(mixed $value): string
    {
        if ($value === null) {
            return 'VARCHAR(255)'; // Tipo por defecto para valores null
        }

        // Mapear DateTime / DateTimeImmutable (DateTimeInterface) a tipo de fecha
        if ($value instanceof DateTime || $value instanceof DateTimeInterface) {
            return 'DATETIME';
        }

        if (is_bool($value)) {
            return 'BOOLEAN';
        }

        if (is_int($value)) {
            return 'INT';
        }

        if (is_float($value)) {
            return 'DECIMAL(10,2)';
        }

        if (is_string($value)) {
            $length = strlen($value);

            if ($length <= 255) {
                return 'VARCHAR(255)';
            }

            if ($length <= 65_535) {
                return 'TEXT';
            }

            return 'LONGTEXT';
        }

        if (is_array($value) || is_object($value)) {
            return 'JSON';
        }

        // Tipo por defecto
        return 'VARCHAR(255)';
    }

    /**
     * Crea una nueva columna en la tabla.
     *
     * @param VersaORM $orm Instancia del ORM
     * @param string $columnName Nombre de la columna
     * @param string $columnType Tipo de la columna
     *
     * @throws VersaORMException
     */
    private function createColumn(VersaORM $orm, string $columnName, string $columnType): void
    {
        $sql = null;

        try {
            // Determinar driver para generar SQL compatible
            $cfg = $orm->getConfig();
            $driverRaw = $cfg['driver'] ?? $cfg['database_type'] ?? 'mysql';
            $driver = strtolower(
                is_string($driverRaw) ? $driverRaw : (is_numeric($driverRaw) ? (string) $driverRaw : 'mysql'),
            );

            // Normalizar tipo destino según driver
            $dbType = strtoupper($columnType);
            if ($driver === 'pgsql' || $driver === 'postgres' || $driver === 'postgresql') {
                // Mapear tipos a PostgreSQL
                switch ($dbType) {
                    case 'DATETIME':
                        // Usar precision de microsegundos para preservar micros
                        $mappedType = 'TIMESTAMP(6) WITHOUT TIME ZONE';
                        break;
                    case 'INT':
                        $mappedType = 'INTEGER';
                        break;
                    case 'BOOLEAN':
                        $mappedType = 'BOOLEAN';
                        break;
                    case 'JSON':
                        $mappedType = 'JSONB';
                        break;
                    case 'TEXT':
                    case 'LONGTEXT':
                        $mappedType = 'TEXT';
                        break;
                    default:
                        $mappedType = $columnType;
                }

                $sql = "ALTER TABLE \"{$this->table}\" ADD COLUMN \"{$columnName}\" {$mappedType}";
            } elseif ($driver === 'sqlite') {
                // SQLite: usar comillas dobles y tipos flexibles; JSON -> TEXT
                switch ($dbType) {
                    case 'DATETIME':
                        // SQLite acepta DATETIME sin precision, pero usaremos TEXT-like storage
                        $mappedType = 'DATETIME';
                        break;
                    case 'INT':
                        $mappedType = 'INTEGER';
                        break;
                    case 'BOOLEAN':
                        $mappedType = 'INTEGER';
                        break;
                    case 'JSON':
                        $mappedType = 'TEXT';
                        break;
                    case 'TEXT':
                    case 'LONGTEXT':
                        $mappedType = 'TEXT';
                        break;
                    default:
                        $mappedType = $columnType;
                }

                $sql = "ALTER TABLE \"{$this->table}\" ADD COLUMN \"{$columnName}\" {$mappedType}";
            } else {
                // MySQL / MariaDB (por defecto)
                switch ($dbType) {
                    case 'DATETIME':
                        // MySQL: preservar micros usando DATETIME(6)
                        $mappedType = 'DATETIME(6)';
                        break;
                    case 'INT':
                        $mappedType = 'INT';
                        break;
                    case 'BOOLEAN':
                        $mappedType = 'TINYINT(1)';
                        break;
                    case 'JSON':
                        $mappedType = 'JSON';
                        break;
                    case 'TEXT':
                        $mappedType = 'TEXT';
                        break;
                    case 'LONGTEXT':
                        $mappedType = 'LONGTEXT';
                        break;
                    default:
                        $mappedType = $columnType;
                }

                $sql = "ALTER TABLE `{$this->table}` ADD COLUMN `{$columnName}` {$mappedType}";
            }

            // Ejecutar la consulta
            $orm->exec($sql);
        } catch (Exception $e) {
            // Si la columna ya existe, ignorar el error (condición de carrera posible)
            $msg = strtolower($e->getMessage());
            if (
                str_contains($msg, 'duplicate column')
                || str_contains($msg, 'already exists')
                || str_contains($msg, 'column "' . strtolower($columnName) . '" of relation')
                || str_contains($msg, 'duplicate column name')
            ) {
                return; // idempotente
            }

            throw new VersaORMException(
                "Failed to create column '{$columnName}' in table '{$this->table}': " . $e->getMessage(),
                'COLUMN_CREATION_FAILED',
                $sql,
                [],
                [
                    'table' => $this->table,
                    'column' => $columnName,
                    'type' => $columnType,
                    'sql' => $sql,
                ],
            );
        }
    }
}
