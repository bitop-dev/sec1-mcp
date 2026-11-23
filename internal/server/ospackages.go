package server

import (
	"context"
	"errors"
	"fmt"

	"github.com/bitop-dev/sec1-mcp/internal/intel"
)

type osPackageInput struct {
	Name    string `json:"name" jsonschema:"the installed package's name as the package manager reports it: libc6, bind9-host, openssl-libs"`
	Version string `json:"version" jsonschema:"the full installed version, with its epoch when it has one: 1:9.18.39-0ubuntu0.22.04.8, 32:9.18.33-15.el10_2.14"`
}

type osPackagesInput struct {
	Distro   string           `json:"distro" jsonschema:"the release the packages are installed on, written any common way: ubuntu 22.04, jammy, debian 12, rhel 9.4, RedHatEnterpriseLinux 9.9, el9, centos 7. For RHEL give the minor release when known"`
	Packages []osPackageInput `json:"packages" jsonschema:"the packages installed from the distribution's own repositories, such as the output of dpkg-query or rpm -qa. Software from a vendor's own repository, such as docker-ce, is checked by product with check_component instead"`
	Limit    int              `json:"limit,omitempty" jsonschema:"most affected packages to return, most urgent first; default 25, at most 100"`
}

type osPackagesOutput struct {
	intel.OSPackagesResult
	Truncated bool   `json:"truncated" jsonschema:"true when packages holds fewer than affected; raise limit to see more"`
	Guidance  string `json:"guidance"`
	Notice    string `json:"notice"`
}

const osPackagesGuidance = "These answers come from the distribution's own security data, which knows about the fixes it copies into old versions; never compare these versions with the upstream project's advisories. fixAvailable counts advisories that installing the distribution's updates fixes; noFixYet counts those it has not fixed, which updating does not help with. Lead with the fixable ones. Packages in notFromDistribution were not checked here: check them by product with check_component. Packages in fromOtherRelease were built for another release and get no updates on this one; say so, and that they should be removed if nothing needs them. Each package lists its three most urgent advisories; call get_advisory for any other."

func (t *tools) checkOSPackages(ctx context.Context, input osPackagesInput) (osPackagesOutput, error) {
	distro, err := intel.ParseDistro(input.Distro)
	if err != nil {
		return osPackagesOutput{}, err
	}
	limit := input.Limit
	switch {
	case limit < 0:
		return osPackagesOutput{}, errors.New("limit must not be negative")
	case limit == 0:
		limit = defaultPackages
	case limit > maxPackagesShown:
		limit = maxPackagesShown
	}
	switch {
	case len(input.Packages) == 0:
		return osPackagesOutput{}, errors.New("no packages given; pass the installed packages with their versions")
	case len(input.Packages) > maxPackages:
		return osPackagesOutput{}, fmt.Errorf("%d packages; the limit is %d per call", len(input.Packages), maxPackages)
	}
	packages := make([]intel.OSPackage, len(input.Packages))
	for i, pkg := range input.Packages {
		packages[i] = intel.OSPackage{Name: pkg.Name, Version: pkg.Version}
	}

	ctx, cancel := context.WithTimeout(ctx, batchDeadline)
	defer cancel()
	result := t.Intel.CheckOSPackages(ctx, distro, packages)
	output := osPackagesOutput{OSPackagesResult: result, Guidance: osPackagesGuidance, Notice: untrustedNotice}
	if len(output.Packages) > limit {
		output.Packages, output.Truncated = output.Packages[:limit], true
	}
	return output, nil
}
