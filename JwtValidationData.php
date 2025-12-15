<?php

namespace sizeg\jwt;

use yii\base\Component;

/**
 * Class JwtValidationData
 *
 * @author SiZE <sizemail@gmail.com>
 */
class JwtValidationData extends Component
{

    /**
     * @var int|null Current time
     */
    public $currentTime = null;

    /**
     * @var int The leeway (in seconds) to use when validating time claims
     */
    public $leeway = 0;

    /**
     * @var ValidationDataWrapper
     */
    protected $validationData;

    /**
     * ValidationData constructor.
     * @param array $config
     */
    public function __construct($config = [])
    {
        parent::__construct($config);
    }

    /**
     * Get validation data wrapper (backward compatibility)
     * @return ValidationDataWrapper
     */
    public function getValidationData()
    {
        if ($this->validationData === null) {
            $this->validationData = new ValidationDataWrapper();
            if ($this->currentTime !== null) {
                $this->validationData->setCurrentTime($this->currentTime);
            }
            if ($this->leeway > 0) {
                $this->validationData->setLeeway($this->leeway);
            }
        }
        return $this->validationData;
    }
}