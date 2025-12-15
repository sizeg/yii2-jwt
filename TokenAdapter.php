<?php

namespace sizeg\jwt;

use Lcobucci\JWT\Token;

/**
 * Token adapter for backward compatibility with lcobucci/jwt 3.x API
 * 
 * This class wraps Token from lcobucci/jwt 4.x and provides methods
 * compatible with version 3.x API (getClaim, getHeader, etc.)
 *
 * @author Dmitriy Demin <sizemail@gmail.com>
 */
class TokenAdapter
{
    /**
     * @var Token The wrapped token from lcobucci/jwt 4.x
     */
    protected $token;

    /**
     * @var Jwt Reference to Jwt instance for validate/verify operations
     */
    protected $jwt;

    /**
     * TokenAdapter constructor.
     * @param Token $token
     * @param Jwt|null $jwt
     */
    public function __construct(Token $token, Jwt $jwt = null)
    {
        $this->token = $token;
        $this->jwt = $jwt;
    }

    /**
     * Get claim value (backward compatibility with 3.x API)
     * @param string $name
     * @return mixed
     */
    public function getClaim($name)
    {
        if (!$this->token->claims()->has($name)) {
            return null;
        }
        return $this->token->claims()->get($name)->value();
    }

    /**
     * Get header value (backward compatibility with 3.x API)
     * @param string $name
     * @return mixed
     */
    public function getHeader($name)
    {
        if (!$this->token->headers()->has($name)) {
            return null;
        }
        return $this->token->headers()->get($name)->toString();
    }

    /**
     * Get all claims (backward compatibility with 3.x API)
     * @return \Lcobucci\JWT\Claims
     */
    public function getClaims()
    {
        return $this->token->claims();
    }

    /**
     * Get all headers (backward compatibility with 3.x API)
     * @return \Lcobucci\JWT\Headers
     */
    public function getHeaders()
    {
        return $this->token->headers();
    }

    /**
     * Validate token (backward compatibility with 3.x API)
     * @param mixed $validationData ValidationDataWrapper or ValidationData object
     * @return bool
     */
    public function validate($validationData)
    {
        if ($this->jwt !== null) {
            // Convert ValidationDataWrapper if needed
            $wrapper = null;
            if ($validationData instanceof ValidationDataWrapper) {
                $wrapper = $validationData;
            } elseif ($validationData !== null) {
                // If it's not a ValidationDataWrapper, try to extract from it
                // This handles backward compatibility with old ValidationData objects
                // In practice, this should be a ValidationDataWrapper from getValidationData()
                return false;
            }
            return $this->jwt->validateToken($this, null, $wrapper);
        }
        return false;
    }

    /**
     * Verify token signature (backward compatibility with 3.x API)
     * @param mixed $signer
     * @param mixed $key
     * @return bool
     */
    public function verify($signer, $key)
    {
        if ($this->jwt !== null) {
            return $this->jwt->verifyToken($this);
        }
        return false;
    }

    /**
     * Get the wrapped token
     * @return Token
     */
    public function getToken()
    {
        return $this->token;
    }

    /**
     * Convert token to string
     * @return string
     */
    public function __toString()
    {
        return (string) $this->token;
    }

    /**
     * Delegate all other method calls to the wrapped token
     * @param string $method
     * @param array $args
     * @return mixed
     */
    public function __call($method, $args)
    {
        return call_user_func_array([$this->token, $method], $args);
    }
}

