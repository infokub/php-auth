<?php

declare(strict_types=1);

namespace Infokub\Auth;

use Firebase\JWT\JWT as FirebaseJWT;
use Firebase\JWT\Key;
use Firebase\JWT\ExpiredException;
use Firebase\JWT\SignatureInvalidException;

/** Remplace SKJWT. Comportement inchangé, uniquement renommage + namespace. */
final class Jwt
{
    public function __construct(
        private readonly string $secret,
        private readonly string $issuer,
        private readonly int $expireSeconds,
    ) {
    }

    /** Crée un JWT à partir de n'importe quel tableau de données. */
    public function create(array $data): string
    {
        $issuedAt = time();

        $payload = array_merge($data, [
            'iss' => $this->issuer,
            'iat' => $issuedAt,
            'exp' => $issuedAt + $this->expireSeconds,
        ]);

        return FirebaseJWT::encode(
            $payload,
            $this->secret,
            'HS256'
        );
    }

    /** Décode et valide un JWT, retourne l'objet payload. */
    public static function validate(
        string $token,
        string $secret,
        bool $asArray = false
    ): object|array {
        try {
            $obj = FirebaseJWT::decode(
                $token,
                new Key($secret, 'HS256')
            );

            return $asArray ? (array) $obj : $obj;
        } catch (ExpiredException $e) {
            throw new JwtException('Token expiré', 401);
        } catch (SignatureInvalidException $e) {
            throw new JwtException('Signature invalide', 401);
        } catch (\Exception $e) {
            throw new JwtException('Token invalide', 401);
        }
    }

    /** Vérifie si un token décodé est expiré. */
    public function isExpired(object $decoded): bool
    {
        return isset($decoded->exp) && time() >= $decoded->exp;
    }

    /** Rafraîchit un token en gardant les données existantes sauf iat/exp/nbf. */
    public function refresh(object $decoded): string
    {
        $data = (array) $decoded;

        unset(
            $data['iat'],
            $data['exp'],
            $data['nbf']
        );

        return $this->create($data);
    }
}