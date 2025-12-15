<?php

namespace sizeg\jwt;

use Lcobucci\Clock\FrozenClock;
use Lcobucci\JWT\Builder;
use Lcobucci\JWT\Claim\Factory as ClaimFactory;
use Lcobucci\JWT\Configuration;
use Lcobucci\JWT\Parser;
use Lcobucci\JWT\Parsing\Decoder;
use Lcobucci\JWT\Parsing\Encoder;
use Lcobucci\JWT\Signer;
use Lcobucci\JWT\Signer\Key;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Token;
use Lcobucci\JWT\Validation\Constraint\IdentifiedBy;
use Lcobucci\JWT\Validation\Constraint\IssuedBy;
use Lcobucci\JWT\Validation\Constraint\PermittedFor;
use Lcobucci\JWT\Validation\Constraint\SignedWith;
use Lcobucci\JWT\Validation\Constraint\ValidAt;
use Yii;
use yii\base\Component;
use yii\base\InvalidArgumentException;

/**
 * JSON Web Token implementation, based on this library:
 * https://github.com/lcobucci/jwt
 *
 * @author Dmitriy Demin <sizemail@gmail.com>
 * @since 1.0.0-a
 */
class Jwt extends Component
{

    /**
     * @var array Supported algorithms
     */
    public $supportedAlgs = [
        'HS256' => \Lcobucci\JWT\Signer\Hmac\Sha256::class,
        'HS384' => \Lcobucci\JWT\Signer\Hmac\Sha384::class,
        'HS512' => \Lcobucci\JWT\Signer\Hmac\Sha512::class,
        'ES256' => \Lcobucci\JWT\Signer\Ecdsa\Sha256::class,
        'ES384' => \Lcobucci\JWT\Signer\Ecdsa\Sha384::class,
        'ES512' => \Lcobucci\JWT\Signer\Ecdsa\Sha512::class,
        'RS256' => \Lcobucci\JWT\Signer\Rsa\Sha256::class,
        'RS384' => \Lcobucci\JWT\Signer\Rsa\Sha384::class,
        'RS512' => \Lcobucci\JWT\Signer\Rsa\Sha512::class,
    ];

    /**
     * @var Key|string $key The key
     */
    public $key;

    /**
     * @var string|array|callable \sizeg\jwtJwtValidationData
     * @see [[Yii::createObject()]]
     */
    public $jwtValidationData = JwtValidationData::class;

    /**
     * @var Configuration|null Configuration object for lcobucci/jwt 4.x
     */
    protected $configuration = null;

    /**
     * Get Configuration object (internal use)
     * @return Configuration
     */
    protected function getConfiguration()
    {
        if ($this->configuration === null) {
            // Determine if key is symmetric or asymmetric
            // For simplicity, assume symmetric (HMAC) by default
            // Users can override by passing Key interface
            $keyContent = $this->key;
            
            // If key is already a Key interface instance, use it directly
            if ($keyContent instanceof Key) {
                $key = $keyContent;
            } elseif (is_string($keyContent) && (strpos($keyContent, 'file://') === 0 || file_exists($keyContent))) {
                // File-based key
                $filePath = str_replace('file://', '', $keyContent);
                $key = InMemory::file($filePath);
            } else {
                // Plain text key
                $key = InMemory::plainText((string) $keyContent);
            }
            
            // Default to HS256 for symmetric signing
            $signer = new \Lcobucci\JWT\Signer\Hmac\Sha256();
            
            $this->configuration = Configuration::forSymmetricSigner($signer, $key);
        }
        
        return $this->configuration;
    }

    /**
     * @see [[Lcobucci\JWT\Builder::__construct()]]
     * @param Encoder|null $encoder (deprecated in 4.x, ignored)
     * @param ClaimFactory|null $claimFactory (deprecated in 4.x, ignored)
     * @return Builder
     */
    public function getBuilder(Encoder $encoder = null, ClaimFactory $claimFactory = null)
    {
        // In 4.x, Builder is obtained through Configuration
        // Parameters are ignored for backward compatibility
        return $this->getConfiguration()->builder();
    }

    /**
     * @see [[Lcobucci\JWT\Parser::__construct()]]
     * @param Decoder|null $decoder (deprecated in 4.x, ignored)
     * @param ClaimFactory|null $claimFactory (deprecated in 4.x, ignored)
     * @return Parser
     */
    public function getParser(Decoder $decoder = null, ClaimFactory $claimFactory = null)
    {
        // In 4.x, Parser is obtained through Configuration
        // Parameters are ignored for backward compatibility
        return $this->getConfiguration()->parser();
    }

    /**
     * @see [[Lcobucci\JWT\ValidationData::__construct()]]
     * @return ValidationDataWrapper
     */
    public function getValidationData()
    {
        return Yii::createObject($this->jwtValidationData)->getValidationData();
    }

    /**
     * @param string $alg
     * @return Signer
     */
    public function getSigner($alg)
    {
        $class = $this->supportedAlgs[$alg];

        return new $class();
    }

    /**
     * @param string $content
     * @param string|null $passphrase
     * @return Key
     */
    public function getKey($content = null, $passphrase = null)
    {
        $content = $content ?: $this->key;

        if ($content instanceof Key) {
            return $content;
        }

        // In 4.x, Key is an interface, use InMemory
        if (is_string($content) && (strpos($content, 'file://') === 0 || file_exists($content))) {
            $filePath = str_replace('file://', '', $content);
            return InMemory::file($filePath, $passphrase);
        }

        return InMemory::plainText((string) $content, $passphrase);
    }

    /**
     * Get validation constraints from ValidationDataWrapper
     * @param ValidationDataWrapper $wrapper
     * @param int|null $currentTime
     * @return array
     */
    protected function getValidationConstraints($wrapper, $currentTime = null)
    {
        $constraints = [];
        
        // Create clock for time validation
        $clockTime = $currentTime !== null ? $currentTime : ($wrapper->getCurrentTime() !== null ? $wrapper->getCurrentTime() : time());
        $clock = new FrozenClock(new \DateTimeImmutable('@' . $clockTime));
        
        // Add ValidAt constraint with leeway support
        $leeway = $wrapper->getLeeway();
        if ($leeway > 0) {
            // Create a custom constraint that applies leeway to ValidAt
            // Leeway logic: for exp we subtract leeway (allow tokens expired within leeway)
            // for nbf/iat we add leeway (allow tokens not yet valid within leeway)
            $constraints[] = new class($clock, $leeway) implements \Lcobucci\JWT\Validation\Constraint {
                private $clock;
                private $leeway;
                private $validAt;
                
                public function __construct(\Lcobucci\Clock\Clock $clock, int $leeway)
                {
                    $this->clock = $clock;
                    $this->leeway = $leeway;
                    // Use ValidAt as base, but we'll override the check
                    $this->validAt = new ValidAt($clock);
                }
                
                public function assert(\Lcobucci\JWT\Token $token): void
                {
                    $now = $this->clock->now();
                    
                    // Check exp with leeway (exp must be > now - leeway)
                    if ($token->claims()->has('exp')) {
                        $exp = $token->claims()->get('exp')->value();
                        if ($exp instanceof \DateTimeInterface) {
                            $expThreshold = $now->modify('-' . $this->leeway . ' seconds');
                            if ($exp <= $expThreshold) {
                                throw \Lcobucci\JWT\Validation\ConstraintViolation::error(
                                    'The token is expired',
                                    $this
                                );
                            }
                        }
                    }
                    
                    // Check nbf with leeway (nbf must be <= now + leeway)
                    if ($token->claims()->has('nbf')) {
                        $nbf = $token->claims()->get('nbf')->value();
                        if ($nbf instanceof \DateTimeInterface) {
                            $nbfThreshold = $now->modify('+' . $this->leeway . ' seconds');
                            if ($nbf > $nbfThreshold) {
                                throw \Lcobucci\JWT\Validation\ConstraintViolation::error(
                                    'The token cannot be used yet',
                                    $this
                                );
                            }
                        }
                    }
                    
                    // Check iat with leeway (iat must be <= now + leeway)
                    if ($token->claims()->has('iat')) {
                        $iat = $token->claims()->get('iat')->value();
                        if ($iat instanceof \DateTimeInterface) {
                            $iatThreshold = $now->modify('+' . $this->leeway . ' seconds');
                            if ($iat > $iatThreshold) {
                                throw \Lcobucci\JWT\Validation\ConstraintViolation::error(
                                    'The token was issued in the future',
                                    $this
                                );
                            }
                        }
                    }
                }
            };
        } else {
            $constraints[] = new ValidAt($clock);
        }
        
        // Add IssuedBy constraint if issuer is set
        if ($wrapper->getIssuer() !== null) {
            $constraints[] = new IssuedBy($wrapper->getIssuer());
        }
        
        // Add PermittedFor constraint if audience is set
        if ($wrapper->getAudience() !== null) {
            $constraints[] = new PermittedFor($wrapper->getAudience());
        }
        
        // Add IdentifiedBy constraint if ID is set
        if ($wrapper->getId() !== null) {
            $constraints[] = new IdentifiedBy($wrapper->getId());
        }
        
        return $constraints;
    }

    /**
     * Extract original Token from TokenAdapter or return as is
     * @param Token|TokenAdapter $token
     * @return Token
     */
    protected function extractToken($token)
    {
        if ($token instanceof TokenAdapter) {
            return $token->getToken();
        }
        return $token;
    }

    /**
     * Parses the JWT and returns a token class
     * @param string $token JWT
     * @param bool $validate
     * @param bool $verify
     * @return TokenAdapter|null
     * @throws \Throwable
     */
    public function loadToken($token, $validate = true, $verify = true)
    {
        try {
            $parsedToken = $this->getParser()->parse((string) $token);
        } catch (\RuntimeException $e) {
            Yii::warning('Invalid JWT provided: ' . $e->getMessage(), 'jwt');
            return null;
        } catch (\InvalidArgumentException $e) {
            Yii::warning('Invalid JWT provided: ' . $e->getMessage(), 'jwt');
            return null;
        } catch (\Exception $e) {
            Yii::warning('Invalid JWT provided: ' . $e->getMessage(), 'jwt');
            return null;
        }

        $tokenAdapter = new TokenAdapter($parsedToken, $this);

        if ($validate && !$this->validateToken($tokenAdapter)) {
            return null;
        }

        if ($verify && !$this->verifyToken($tokenAdapter)) {
            return null;
        }

        return $tokenAdapter;
    }

    /**
     * Validate token
     * @param Token|TokenAdapter $token token object
     * @param int|null $currentTime
     * @param ValidationDataWrapper|null $validationDataWrapper Optional validation data wrapper
     * @return bool
     */
    public function validateToken($token, $currentTime = null, $validationDataWrapper = null)
    {
        if ($validationDataWrapper === null) {
            $validationDataWrapper = $this->getValidationData();
        }
        if ($currentTime !== null) {
            $validationDataWrapper->setCurrentTime($currentTime);
        }
        
        $originalToken = $this->extractToken($token);
        $constraints = $this->getValidationConstraints($validationDataWrapper, $currentTime);
        
        return $this->getConfiguration()->validator()->validate($originalToken, ...$constraints);
    }

    /**
     * Verify token signature
     * @param Token|TokenAdapter $token token object
     * @return bool
     * @throws \Throwable
     */
    public function verifyToken($token)
    {
        $originalToken = $this->extractToken($token);
        
        // Get algorithm from token header
        $algHeader = $originalToken->headers()->get('alg');
        if ($algHeader === null) {
            return false;
        }
        $alg = $algHeader->toString();

        if (empty($this->supportedAlgs[$alg])) {
            throw new InvalidArgumentException('Algorithm not supported');
        }

        /** @var Signer $signer */
        $signer = Yii::createObject($this->supportedAlgs[$alg]);
        
        // Get key for verification
        $key = $this->getKey();
        
        // In 4.x/5.x, verification is done using SignedWith constraint
        try {
            $constraint = new SignedWith($signer, $key);
            $constraint->assert($originalToken);
            return true;
        } catch (\Lcobucci\JWT\Validation\ConstraintViolation $e) {
            Yii::warning('Token verification failed: ' . $e->getMessage(), 'jwt');
            return false;
        } catch (\Exception $e) {
            Yii::warning('Token verification failed: ' . $e->getMessage(), 'jwt');
            return false;
        }
    }
}
