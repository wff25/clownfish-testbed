package network

import "clownfish/src/utils/serialize"

type NetworkConfig struct {
	Retry int `json:"retry"`

	UseBridge   bool     `json:"useBridge"` // whether to use bridge network (Docker only)
	AddressList []string `json:"addressList"`
}

var NetworkConfigDefault = NetworkConfig{
	Retry: 20,

	UseBridge:   false,
	AddressList: []string{},
}

func NewNetworkConfig(file string) *NetworkConfig {
	config := &NetworkConfig{}
	if err := serialize.ReadJsonFromFile(file, config); err != nil {
		return nil
	}
	return config
}

func (c *NetworkConfig) Save(file string) error {
	return serialize.WriteJsonToFile(file, c)
}
