<?php

namespace sizeg\jwt\tests;

class JwtTest extends TestCase
{

    /**
     * Secret key
     */
    const SECRET = 'secret';
    
    /**
     * Issuer
     */
    const ISSUER = 'http://example.com';
    
    /**
     * Audience
     */
    const AUDIENCE = 'http://example.org';
    
    /**
     * Id
     */
    const ID = '4f1g23a12aa';

    /**
     * @var Jwt
     */
    public $jwt;

    /**
     * @ineritdoc
     */
    public function setUp()
    {
        $this->jwt = \Yii::createObject(\sizeg\jwt\Jwt::class, [
            ['key' => self::SECRET]
        ]);
    }

    /**
     * @return Sha256 signer
     */
    public function getSignerSha256()
    {
        return new \Lcobucci\JWT\Signer\Hmac\Sha256();
    }

    /**
     * @return \sizeg\jwt\TokenAdapter created token
     */
    public function createTokenWithSignature()
    {
        $now = new \DateTimeImmutable();
        $signer = $this->getSignerSha256();
        $key = $this->jwt->getKey();
        $token = $this->jwt->getBuilder()->issuedBy(self::ISSUER) // Configures the issuer (iss claim)
                ->permittedFor(self::AUDIENCE) // Configures the audience (aud claim)
                ->identifiedBy(self::ID, true) // Configures the id (jti claim), replicating as a header item
                ->issuedAt($now) // Configures the time that the token was issue (iat claim)
                ->expiresAt($now->modify('+1 hour')) // Configures the expiration time of the token (exp claim)
                ->withClaim('uid', 1) // Configures a new claim, called "uid"
                ->getToken($signer, $key); // Retrieves the generated token with signature
        
        // Wrap in TokenAdapter for backward compatibility
        return new \sizeg\jwt\TokenAdapter($token, $this->jwt);
    }
    
    /**
     * @return ValidationData
     */
    public function getValidationData()
    {
        $data = $this->jwt->getValidationData(); // It will use the current time to validate (iat, nbf and exp)
        $data->setIssuer(self::ISSUER);
        $data->setAudience(self::AUDIENCE);
        $data->setId(self::ID);
        return $data;
    }

    /**
     * Validate token with signature
     */
    public function testValidateTokenWithSignature()
    {
        $token = $this->createTokenWithSignature();
        $data = $this->getValidationData();
        $signer = $this->getSignerSha256();
        $key = $this->jwt->getKey();
        $is_verify = $token->verify($signer, $key);
        $is_valid = $token->validate($data); // true, because validation information is equals to data contained on the token
        $this->assertTrue($is_verify && $is_valid);
    }
    
    /**
     * Validate token timeout with signature
     */
    public function testValidateTokenTimeoutWithSignature()
    {
        $token = $this->createTokenWithSignature();
        $data = $this->getValidationData();
        $data->setCurrentTime(time() + 4000); // changing the validation time to future
        $signer = $this->getSignerSha256();
        $key = $this->jwt->getKey();
        $is_verify = $token->verify($signer, $key);
        $is_valid = $token->validate($data); // false, because token is expired since current time is greater than exp
        $this->assertFalse($is_verify && $is_valid);
    }
}
