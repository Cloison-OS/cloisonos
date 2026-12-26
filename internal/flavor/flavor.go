// SPDX-License-Identifier: BSD-2-Clause

// Package flavor dit si l'appliance est Flex ou Locked (ADR-0010). La flavor
// compilée (étiquette de compilation « locked ») l'emporte : un binaire Locked
// reste Locked quel que soit os-release. Un binaire Flex suit la variante
// d'os-release, qui ne peut que durcir (VARIANT=Locked).
package flavor

// Flavor est Flex ou Locked.
type Flavor string

const (
	Flex   Flavor = "Flex"
	Locked Flavor = "Locked"
)

// Effective renvoie la flavor en vigueur, d'après la flavor compilée et la
// variante lue dans os-release (VARIANT).
func Effective(variant string) Flavor {
	if Compiled == Locked || variant == string(Locked) {
		return Locked
	}
	return Flex
}
