package main

import (
	"fmt"
	"slices"

	"clownfish/src/utils/serialize"
)

type ConditionalParam struct {
	WhenValue string   `json:"when_value"`
	Params    []string `json:"params"`
}

type ChangingParam struct {
	Param             string             `json:"param"`
	Values            []string           `json:"values"`
	SubParams         []ChangingParam    `json:"sub_params,omitempty"`
	ConditionalParams []ConditionalParam `json:"conditional_params,omitempty"`
}

func selectedSubParamValue(param ChangingParam, index int) (string, bool) {
	if index < 0 || index >= len(param.Values) || param.Values[index] == "" {
		return "", false
	}
	return param.Values[index], true
}

func conditionalParamsForValue(param ChangingParam, value string) []string {
	for _, conditional := range param.ConditionalParams {
		if conditional.WhenValue == value {
			return conditional.Params
		}
	}
	return nil
}

func validateChangingParams(paramList []ChangingParam) error {
	for _, param := range paramList {
		if len(param.Values) == 0 {
			return fmt.Errorf("changing param %s has no values", param.Param)
		}
		for _, subParam := range param.SubParams {
			if len(subParam.Values) != len(param.Values) {
				return fmt.Errorf("changing param %s subparam %s has different number of values", param.Param, subParam.Param)
			}
		}
		for _, conditional := range param.ConditionalParams {
			if !slices.Contains(param.Values, conditional.WhenValue) {
				return fmt.Errorf("changing param %s has conditional parameters for unknown value %s", param.Param, conditional.WhenValue)
			}
			if len(conditional.Params)%2 != 0 {
				return fmt.Errorf("changing param %s conditional parameters for %s must be flag-value pairs", param.Param, conditional.WhenValue)
			}
		}
	}
	return nil
}

type AWSNodeConfig struct {
	Num int `json:"num"`

	Region string `json:"region"`
	AMI    string `json:"ami"`
	Type   string `json:"type"`
}

type RunConfig struct {
	RemoteMode bool `json:"remote"`

	DockerImage string `json:"docker_image"`

	// local mode settings
	Prefix string `json:"container_prefix"`

	// remote mode settings
	VPCCIDR        string `json:"vpc_cidr"`
	SubnetCIDR     string `json:"subnet_cidr"`
	SubnetInterval int    `json:"subnet_interval"`
	KeyName        string `json:"key_name"`
	KeyDir         string `json:"key_dir"`
	ProjTagKey     string `json:"tag_key"`
	ProjTagValue   string `json:"tag_value"`
	ExpTagKey      string `json:"exp_tag_key"`
	ExpTagValue    string `json:"exp_tag_value"`

	CtrlPort int `json:"ctrl_port"`
	P2PPort  int `json:"p2p_port"`

	UseTC      bool `json:"use_tc"`
	Rate       int  `json:"tc_rate"`
	Ceil       int  `json:"tc_ceil"`
	P2PRate    int  `json:"p2p_rate"`
	P2PCeil    int  `json:"p2p_ceil"`
	WorkerRate int  `json:"worker_rate"`
	WorkerCeil int  `json:"worker_ceil"`

	AWSNodeConfigs []AWSNodeConfig `json:"aws_node_configs"`

	// batch run settings
	ChangingParamList []ChangingParam `json:"changing_param_list"`

	ConfigGenParam []string `json:"config_gen_param"` // launcher supplies -d and varying parameters
	RunParam       []string `json:"run_param"`        // launcher reserves -d, -c, -v, -n, -k and -noInit
}

func (c *RunConfig) Save(path string) error {
	return serialize.WriteJsonToFile(path, c)
}
