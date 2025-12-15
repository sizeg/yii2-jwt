<?php

namespace sizeg\jwt;

/**
 * ValidationData wrapper for backward compatibility
 * 
 * This class provides methods compatible with lcobucci/jwt 3.x ValidationData API
 * while storing parameters internally for use with Constraints in 4.x
 *
 * @author Dmitriy Demin <sizemail@gmail.com>
 */
class ValidationDataWrapper
{
    /**
     * @var string|null Issuer
     */
    protected $issuer = null;

    /**
     * @var string|null Audience
     */
    protected $audience = null;

    /**
     * @var string|null ID
     */
    protected $id = null;

    /**
     * @var int|null Current time
     */
    protected $currentTime = null;

    /**
     * @var int Leeway in seconds
     */
    protected $leeway = 0;

    /**
     * Set issuer
     * @param string $issuer
     */
    public function setIssuer($issuer)
    {
        $this->issuer = $issuer;
    }

    /**
     * Set audience
     * @param string $audience
     */
    public function setAudience($audience)
    {
        $this->audience = $audience;
    }

    /**
     * Set ID
     * @param string $id
     */
    public function setId($id)
    {
        $this->id = $id;
    }

    /**
     * Set current time
     * @param int $time
     */
    public function setCurrentTime($time)
    {
        $this->currentTime = $time;
    }

    /**
     * Set leeway
     * @param int $leeway
     */
    public function setLeeway($leeway)
    {
        $this->leeway = (int) $leeway;
    }

    /**
     * Get issuer
     * @return string|null
     */
    public function getIssuer()
    {
        return $this->issuer;
    }

    /**
     * Get audience
     * @return string|null
     */
    public function getAudience()
    {
        return $this->audience;
    }

    /**
     * Get ID
     * @return string|null
     */
    public function getId()
    {
        return $this->id;
    }

    /**
     * Get current time
     * @return int|null
     */
    public function getCurrentTime()
    {
        return $this->currentTime;
    }

    /**
     * Get leeway
     * @return int
     */
    public function getLeeway()
    {
        return $this->leeway;
    }
}

