package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	akeyless "github.com/akeylesslabs/akeyless-go/v2"
	flags "github.com/jessevdk/go-flags"
	"github.com/logrusorgru/aurora/v4"
	"github.com/vito/twentythousandtonnesofcrudeoil"
	"k8s.io/client-go/tools/clientcmd"
)

// Declare a variable to hold the exit function. In real code, this will call os.Exit.
var exitFunc = os.Exit

var akeylessTokenPattern = regexp.MustCompile(`\bt-[A-Za-z0-9_.-]+`)

const (
	maxGatewayResponseBytes     = 10 << 20 // 10 MiB
	maxTokenReviewResponseBytes = 1 << 20  // 1 MiB
	redactedPlaceholder         = "[REDACTED]"
)

// mightExit would be part of your actual application code.
func mightExit(shouldExit bool, errorCode int) {
	if shouldExit {
		fmt.Println(aurora.BrightCyan("Exiting application..."))
		exitFunc(errorCode)
	}

	fmt.Println("The application continues...")
}

func getKubeconfigPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}

	kubeconfig := filepath.Join(home, ".kube", "config")
	return kubeconfig, nil
}

type Options struct {
	Token             string `short:"t" long:"token" description:"Akeyless token" required:"false"`
	ApiGatewayUrl     string `short:"u" long:"api-gateway-url" description:"Akeyless API Gateway URL" required:"false" default:"https://api.akeyless.io"`
	GatewayNameFilter string `short:"g" long:"gateway-name-filter" description:"Akeyless Gateway Name Filter" required:"false"`
	Verbose           bool   `short:"V" long:"verbose" description:"Show verbose debug information"`
	Version           bool   `short:"v" long:"version" description:"Print the version number and exit" required:"false"`
}

type KubeAuthConfig struct {
	Name                 string `json:"name,omitempty"`
	ID                   string `json:"id,omitempty"`
	ProtectionKey        string `json:"protection_key,omitempty"`
	AuthMethodAccessID   string `json:"auth_method_access_id,omitempty"`
	AuthMethodPrvKeyPem  string `json:"auth_method_prv_key_pem,omitempty"`
	AmTokenExpiration    int    `json:"am_token_expiration,omitempty"`
	K8SHost              string `json:"k8s_host,omitempty"`
	K8SCaCert            string `json:"k8s_ca_cert,omitempty"`
	K8STokenReviewerJwt  string `json:"k8s_token_reviewer_jwt,omitempty"`
	K8SIssuer            string `json:"k8s_issuer,omitempty"`
	K8SPubKeysPem        string `json:"k8s_pub_keys_pem,omitempty"`
	DisableIssValidation bool   `json:"disable_iss_validation,omitempty"`
	UseLocalCaJwt        bool   `json:"use_local_ca_jwt,omitempty"`
	ClusterAPIType       string `json:"cluster_api_type,omitempty"`
}

type KubeAuthConfigs struct {
	K8SAuths []KubeAuthConfig `json:"k8s_auths,omitempty"`
}

type GatewayKubeAuthConfigs struct {
	KubeAuthConfigs   KubeAuthConfigs
	GwClusterIdentity *akeyless.GwClusterIdentity
}

type TokenReviewPayload struct {
	Kind       string `json:"kind,omitempty"`
	APIVersion string `json:"apiVersion,omitempty"`
	Spec       Spec   `json:"spec,omitempty"`
}

type TokenReviewResponse struct {
	Kind       string   `json:"kind,omitempty"`
	APIVersion string   `json:"apiVersion,omitempty"`
	Metadata   Metadata `json:"metadata,omitempty"`
	Spec       Spec     `json:"spec,omitempty"`
	Status     Status   `json:"status,omitempty"`
}
type Metadata struct {
	CreationTimestamp interface{} `json:"creationTimestamp,omitempty"`
}
type Spec struct {
	Token string `json:"token,omitempty"`
}
type Extra struct {
	AuthenticationKubernetesIoPodName []string `json:"authentication.kubernetes.io/pod-name,omitempty"`
	AuthenticationKubernetesIoPodUID  []string `json:"authentication.kubernetes.io/pod-uid,omitempty"`
}
type User struct {
	Username string   `json:"username,omitempty"`
	UID      string   `json:"uid,omitempty"`
	Groups   []string `json:"groups,omitempty"`
	Extra    Extra    `json:"extra,omitempty"`
}
type Status struct {
	Authenticated bool     `json:"authenticated,omitempty"`
	User          User     `json:"user,omitempty"`
	Audiences     []string `json:"audiences,omitempty"`
}

// Declare a new variable that will be set during the build process.
var version string
var commit string
var date string
var timeout = 30000 * time.Millisecond
var listAllRunningGatewayKubeConfigs = make([]GatewayKubeAuthConfigs, 0)

const GATEWAY_RUNNING_STATUS = "Running"
const EXIT_CODE_SUCCESS = 0
const EXIT_CODE_ERROR = 1

var options Options

func redactTokens(input string) string {
	return akeylessTokenPattern.ReplaceAllString(input, redactedPlaceholder)
}

// redactKubeAuthConfigs returns a copy safe for verbose logging with
// private keys and reviewer JWTs replaced by [REDACTED].
func redactKubeAuthConfigs(configs KubeAuthConfigs) KubeAuthConfigs {
	redacted := KubeAuthConfigs{
		K8SAuths: make([]KubeAuthConfig, len(configs.K8SAuths)),
	}
	for i, cfg := range configs.K8SAuths {
		if cfg.AuthMethodPrvKeyPem != "" {
			cfg.AuthMethodPrvKeyPem = redactedPlaceholder
		}
		if cfg.K8STokenReviewerJwt != "" {
			cfg.K8STokenReviewerJwt = redactedPlaceholder
		}
		redacted.K8SAuths[i] = cfg
	}
	return redacted
}

// validateHTTPSURL ensures a base URL uses https:// and has no embedded
// credentials, query parameters, or fragment.
func validateHTTPSURL(rawURL, label string) (string, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return "", fmt.Errorf("%s is empty", label)
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("%s is not a valid URL: %w", label, err)
	}
	if !strings.EqualFold(parsed.Scheme, "https") {
		return "", fmt.Errorf("%s must use the https:// scheme", label)
	}
	if parsed.Host == "" {
		return "", fmt.Errorf("%s must include a valid host", label)
	}
	if parsed.User != nil {
		return "", fmt.Errorf("%s must not contain embedded credentials", label)
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", fmt.Errorf("%s must not contain query parameters or fragments", label)
	}
	return strings.TrimRight(trimmed, "/"), nil
}

// buildK8sTLSConfig builds a TLS config verifying the Kubernetes API server
// certificate against the configured CA cert (or system roots when empty).
func buildK8sTLSConfig(caCert string) (*tls.Config, error) {
	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}

	trimmed := strings.TrimSpace(caCert)
	if trimmed == "" {
		return tlsConfig, nil
	}

	var pemBytes []byte
	if strings.Contains(trimmed, "-----BEGIN") {
		pemBytes = []byte(trimmed)
	} else {
		decoded, err := base64.StdEncoding.DecodeString(trimmed)
		if err != nil {
			return nil, fmt.Errorf("failed to base64-decode k8s_ca_cert: %w", err)
		}
		pemBytes = decoded
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("failed to parse PEM certificate(s) from k8s_ca_cert")
	}
	tlsConfig.RootCAs = pool
	return tlsConfig, nil
}

func noRedirect(_ *http.Request, _ []*http.Request) error {
	return http.ErrUseLastResponse
}

func main() {
	parser := flags.NewParser(&options, flags.HelpFlag|flags.PassDoubleDash)
	parser.NamespaceDelimiter = "-"

	twentythousandtonnesofcrudeoil.TheEnvironmentIsPerfectlySafe(parser, "AKEYLESS_")

	_, err := parser.Parse()
	handleError(parser, err)

	if options.Version {
		fmt.Println("Version:", version)
		fmt.Println("Commit:", commit)
		fmt.Println("Date:", date)
		mightExit(true, EXIT_CODE_SUCCESS)
	}

	// error if token is not set
	if len(options.Token) == 0 {
		printErrorMessages("", "Akeyless token is not set. Please set the token using the -t or --token flag or set the AKEYLESS_TOKEN environment variable")
		mightExit(true, EXIT_CODE_ERROR)
	}

	validatedApiGatewayUrl, err := validateHTTPSURL(options.ApiGatewayUrl, "Akeyless API Gateway URL")
	if err != nil {
		printErrorMessages(err.Error(), "Invalid Akeyless API Gateway URL:")
		mightExit(true, EXIT_CODE_ERROR)
	}
	options.ApiGatewayUrl = validatedApiGatewayUrl

	// Get kubeconfig path
	kubeconfig, err := getKubeconfigPath()
	if err != nil {
		fmt.Println("Error getting kubeconfig path:", err)
		mightExit(true, EXIT_CODE_ERROR)
	}

	fmt.Println("Kubeconfig path:", aurora.BrightGreen(kubeconfig))

	config, err := clientcmd.LoadFromFile(kubeconfig)
	if err != nil {
		fmt.Println("Error loading kubeconfig:", err)
		mightExit(true, EXIT_CODE_ERROR)
	}

	currentContext := config.CurrentContext
	contextDetails := config.Contexts[currentContext]
	if contextDetails == nil {
		printErrorMessages(currentContext, "Current kubeconfig context not found:")
		mightExit(true, EXIT_CODE_ERROR)
	}
	clusterDetails := config.Clusters[contextDetails.Cluster]
	if clusterDetails == nil {
		printErrorMessages(contextDetails.Cluster, "Cluster referenced by current kubeconfig context not found:")
		mightExit(true, EXIT_CODE_ERROR)
	}

	fmt.Println("Current context:", aurora.BrightGreen(currentContext))
	fmt.Println("Cluster:", aurora.BrightGreen(contextDetails.Cluster))
	fmt.Println("Namespace:", aurora.BrightGreen(contextDetails.Namespace))
	fmt.Println("User:", aurora.BrightGreen(contextDetails.AuthInfo))

	if len(options.GatewayNameFilter) > 0 {
		fmt.Println("Gateway Name Filter Flag Set:", aurora.BrightCyan(options.GatewayNameFilter))
	}

	if options.ApiGatewayUrl != "https://api.akeyless.io" && len(options.ApiGatewayUrl) > 0 {
		fmt.Println("Akeyless API Gateway URL Flag Set:", aurora.BrightCyan(options.ApiGatewayUrl))
	}

	// print verbose if flag is enabled
	if options.Verbose {
		fmt.Println("Verbose Flag Set:", aurora.BrightCyan(options.Verbose))
	}

	base64EncodedCertificateAuthorityData := base64.StdEncoding.EncodeToString(clusterDetails.CertificateAuthorityData)
	if options.Verbose {
		fmt.Println("Certificate authority data:", base64EncodedCertificateAuthorityData)
		fmt.Println("Kubernetes Cluster Endpoint Url:", clusterDetails.Server)
	}

	// Initialize Akeyless client
	client := akeyless.NewAPIClient(&akeyless.Configuration{
		Servers: []akeyless.ServerConfiguration{
			{
				URL: options.ApiGatewayUrl,
			},
		},
	}).V2Api

	gatewayListResponse := retrieveListOfGatewaysUsingToken(client, options.Token)
	clusters := gatewayListResponse.GetClusters()

	for _, gateway := range clusters {
		// filter gateways by status so that only the status of "Running" are processed
		gatewayStatus := gateway.GetStatus()
		if gatewayStatus != GATEWAY_RUNNING_STATUS {
			continue
		}

		// We are in a running gateway cluster so let's gather all the k8s auth configs we can get
		displayName := gateway.GetDisplayName()
		clusterName := gateway.GetClusterName()
		usableClusterName := clusterName
		if len(displayName) > 0 {
			usableClusterName = displayName
		}

		if options.Verbose {
			fmt.Println("GW Cluster Usable Name:", usableClusterName)
		}

		// Check if the gateway cluster Url is set because we can only search for the cluster if it is set
		if gateway.ClusterUrl == nil {
			if options.Verbose {
				fmt.Println("Gateway cluster URL is not set")
			}
			continue
		}
		if options.Verbose {
			fmt.Println("Gateway cluster URL:", gateway.GetClusterUrl())
		}
	}

	lookupAllK8sAuthConfigsFromRunningGateways(clusters)

	foundAnyMatch := false

	// loop through all the auth configs and compare the K8SHost property with the retrieved cluster endpoint of clusterDetails.Server
	for _, gatewayKubeAuthConfig := range listAllRunningGatewayKubeConfigs {
		for _, kubeAuthConfig := range gatewayKubeAuthConfig.KubeAuthConfigs.K8SAuths {
			if kubeAuthConfig.K8SHost == clusterDetails.Server {
				foundAnyMatch = true
				fmt.Println()
				gatewayClusterName := gatewayKubeAuthConfig.GwClusterIdentity.GetClusterName()
				gatewayClusterDisplayName := gatewayKubeAuthConfig.GwClusterIdentity.GetDisplayName()
				fmt.Println("Found matching K8S Auth Config for Gateway Cluster:", aurora.BrightGreen(gatewayClusterName))
				if len(gatewayClusterDisplayName) > 0 {
					fmt.Println("Gateway Cluster Display Name:", aurora.BrightGreen(gatewayClusterDisplayName))
				}
				fmt.Println("Found matching K8S Auth Config for kubernetes cluster:", aurora.BrightGreen(kubeAuthConfig.K8SHost))
				fmt.Println("K8S Auth Config Name:", aurora.BrightGreen(kubeAuthConfig.Name))
				fmt.Println("K8S Auth Config Access ID:", aurora.BrightGreen(kubeAuthConfig.AuthMethodAccessID))

				if kubeAuthConfig.K8SCaCert != base64EncodedCertificateAuthorityData {
					fmt.Println("K8S Auth Config CA Cert does NOT match kubeconfig CA cert for auth config:", aurora.BrightRed(kubeAuthConfig.Name))
				} else {
					fmt.Println("K8S Auth Config CA Cert matches the Kubernetes Auth Config Name:", aurora.BrightGreen("CA Cert matches"))
				}

				// Validate Token Reviewer JWT Access
				validatedHost, hostErr := validateHTTPSURL(kubeAuthConfig.K8SHost, "k8s_host")
				if hostErr != nil {
					fmt.Println("Skipping TokenReview check:", aurora.BrightRed(hostErr.Error()))
					continue
				}
				reviewResp, err := lookupTokenReviewerStatus(validatedHost+"/apis/authentication.k8s.io/v1/tokenreviews", kubeAuthConfig)
				if err != nil {
					fmt.Println("TokenReview request error:", aurora.BrightRed(redactTokens(err.Error())))
				}
				if err == nil && reviewResp.Status.Authenticated {
					fmt.Println("Token Reviewer JWT Access is valid for user:", aurora.BrightGreen(reviewResp.Status.User.Username))
				} else {
					fmt.Println("Token Reviewer JWT Access is NOT valid for auth config:", aurora.BrightRed(kubeAuthConfig.Name))
				}
			}
		}
	}

	if !foundAnyMatch {
		fmt.Println()
		printErrorMessages(clusterDetails.Server, "Unable to find any existing gateway k8s auth config with this kubernetes host endpoint:")
	}
}

func retrieveListOfGatewaysUsingToken(client *akeyless.V2ApiService, token string) akeyless.GatewaysListResponse {
	if len(token) == 0 {
		printErrorMessages("", "Akeyless token is not set. Please set the token using the -t or --token flag or set the AKEYLESS_TOKEN environment variable")
		mightExit(true, EXIT_CODE_ERROR)
		return akeyless.GatewaysListResponse{}
	}

	listGatewaysBody := akeyless.ListGateways{
		Token: &token,
	}
	gatewayListResponse, _, err := client.ListGateways(context.Background()).Body(listGatewaysBody).Execute()
	if err != nil {
		printErrorMessages(redactTokens(err.Error()), "Unable to retrieve list of gateways with provided token:")
		mightExit(true, EXIT_CODE_ERROR)
		return akeyless.GatewaysListResponse{}
	}
	return gatewayListResponse
}

func printErrorMessages(context string, messages ...string) {
	fmt.Println(aurora.BrightRed("========================================================================================================================="))
	for _, msg := range messages {
		errorMessage := aurora.BrightRed(msg)
		if len(context) > 0 {
			fmt.Println(errorMessage, context)
		} else {
			fmt.Println(errorMessage)
		}
	}
	fmt.Println(aurora.BrightRed("========================================================================================================================="))
}

func handleError(helpParser *flags.Parser, err error) {
	if err != nil {
		if flagsErr, ok := err.(*flags.Error); ok && flagsErr.Type == flags.ErrHelp {
			fmt.Println(err)
			mightExit(true, EXIT_CODE_SUCCESS)
		} else {
			fmt.Fprintf(os.Stderr, "error: %s\n", err)
		}

		mightExit(true, EXIT_CODE_ERROR)
	}
}

func lookupK8sAuthConfigs(cluster akeyless.GwClusterIdentity) KubeAuthConfigs {
	_, isClusterUrlSet := cluster.GetClusterUrlOk()
	var k8sAuthConfigs KubeAuthConfigs

	if !isClusterUrlSet {
		if options.Verbose {
			fmt.Println("Cluster URL is not set for ", cluster.GetClusterName())
		}
		return generateEmptyK8sAuthConfigs()
	}

	baseURL, urlErr := validateHTTPSURL(cluster.GetClusterUrl(), "gateway cluster URL")
	if urlErr != nil {
		fmt.Println("Skipping gateway with invalid cluster URL:", urlErr)
		return generateEmptyK8sAuthConfigs()
	}

	endpointURL := baseURL + "/config/k8s-auths"

	// If verbose logging is enabled then print the url
	if options.Verbose {
		fmt.Println("Cluster URL with k8s auth path:", endpointURL)
	}

	httpClient := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
			},
		},
		CheckRedirect: noRedirect,
	}

	req, err := http.NewRequest(http.MethodGet, endpointURL, nil)
	if err != nil {
		fmt.Println("Unable to build request for k8s auth configs:", err)
		return generateEmptyK8sAuthConfigs()
	}

	req.Header.Set("Authorization", "Bearer "+options.Token)

	res, err := httpClient.Do(req)
	if err != nil {
		fmt.Println("Unable to get k8s auth configs:", baseURL, redactTokens(err.Error()))
		return generateEmptyK8sAuthConfigs()
	}
	defer res.Body.Close()

	if res.StatusCode < 200 || res.StatusCode >= 300 {
		fmt.Printf("Unable to get k8s auth configs from %s: HTTP %d\n", baseURL, res.StatusCode)
		return generateEmptyK8sAuthConfigs()
	}

	body, err := io.ReadAll(io.LimitReader(res.Body, maxGatewayResponseBytes))
	if err != nil {
		fmt.Println("Unable to read k8s auth configs response:", err)
		return generateEmptyK8sAuthConfigs()
	}

	if err := json.Unmarshal(body, &k8sAuthConfigs); err != nil {
		fmt.Println("Unable to parse k8s auth configs response:", err)
		return generateEmptyK8sAuthConfigs()
	}

	// If verbose logging is enabled then print redacted k8s auth configs as json
	if options.Verbose {
		k8sAuthConfigsJson, _ := json.Marshal(redactKubeAuthConfigs(k8sAuthConfigs))
		fmt.Println("K8s auth configs:", string(k8sAuthConfigsJson))
	}

	return k8sAuthConfigs
}

func generateEmptyK8sAuthConfigs() KubeAuthConfigs {
	return KubeAuthConfigs{
		K8SAuths: []KubeAuthConfig{},
	}
}

func afterLastSlash(s string) string {
	i := strings.LastIndex(s, "/")
	if i == -1 {
		// No slash found, return the entire string
		return s
	}
	// Return everything after the last slash
	return s[i+1:]
}

func lookupAllK8sAuthConfigsFromRunningGateways(listRunningGateways []akeyless.GwClusterIdentity) {
	for i := range listRunningGateways {
		g := listRunningGateways[i]
		clusterNameMatches := false
		clusterUrlIsConfigured := false
		clusterIsRunning := false

		if options.GatewayNameFilter != "" {
			displayName := g.GetDisplayName()
			clusterName := g.GetClusterName()
			shortClusterName := afterLastSlash(clusterName)
			var usableClusterName string
			const defaultClusterName = "defaultCluster"
			if len(displayName) > 0 {
				usableClusterName = displayName
			} else if len(shortClusterName) > 0 && shortClusterName != defaultClusterName {
				usableClusterName = shortClusterName
			} else {
				usableClusterName = clusterName
			}

			if usableClusterName != "" {
				if options.Verbose {
					fmt.Println("Usable Cluster Name:", aurora.BrightYellow(usableClusterName))
				}
			} else {
				if options.Verbose {
					fmt.Println("Usable Cluster Name is empty so using full cluster name")
				}
				usableClusterName = clusterName
			}

			if strings.HasPrefix(usableClusterName, options.GatewayNameFilter) {
				if options.Verbose {
					fmt.Println("Gateway Name Filter matches so processing gateway")
				}
				clusterNameMatches = true
			} else {
				if options.Verbose {
					fmt.Println("Gateway Name Filter does NOT match so skipping gateway")
				}
			}
		} else {
			// If no gateway name filter is set then process all gateways
			clusterNameMatches = true
		}

		gClusterUrl, gClusterUrlIsSet := g.GetClusterUrlOk()
		if gClusterUrlIsSet && gClusterUrl != nil && len(*gClusterUrl) > 0 {
			if options.Verbose {
				fmt.Println("Gateway cluster URL is set so processing gateway:", aurora.BrightYellow(*gClusterUrl))
			}
			clusterUrlIsConfigured = true
		} else {
			if options.Verbose {
				fmt.Println("Gateway cluster URL is NOT set so skipping gateway")
			}
		}

		gStatus, gStatusIsSet := g.GetStatusOk()
		if gStatusIsSet && gStatus != nil && *gStatus == GATEWAY_RUNNING_STATUS {
			if options.Verbose {
				fmt.Println("Gateway Status is 'Running':", aurora.BrightGreen(*gStatus), aurora.BrightGreen(g.GetClusterName()))
			}
			clusterIsRunning = true
		} else {
			if options.Verbose {
				fmt.Println("Gateway Status is NOT 'Running':", aurora.BrightYellow(g.GetStatus()), aurora.BrightYellow(g.GetClusterName()))
			}
		}

		// Only lookup the k8s auth configs if the cluster name matches, the cluster url is configured and the cluster is running
		lookupThisGateway := clusterNameMatches && clusterUrlIsConfigured && clusterIsRunning

		if lookupThisGateway {
			gwKubeAuthConfigs := lookupK8sAuthConfigs(g)
			// If there are any k8s auth configs then add them to the list
			if len(gwKubeAuthConfigs.K8SAuths) > 0 {
				gwCopy := g
				gatewayKubeAuthConfigs := GatewayKubeAuthConfigs{
					GwClusterIdentity: &gwCopy,
					KubeAuthConfigs:   gwKubeAuthConfigs,
				}
				listAllRunningGatewayKubeConfigs = append(listAllRunningGatewayKubeConfigs, gatewayKubeAuthConfigs)
			}
		}
	}
}

func lookupTokenReviewerStatus(endpointURL string, kubeAuthConfig KubeAuthConfig) (TokenReviewResponse, error) {
	var result TokenReviewResponse

	validatedURL, err := validateHTTPSURL(endpointURL, "TokenReview endpoint URL")
	if err != nil {
		return result, err
	}

	tlsConfig, err := buildK8sTLSConfig(kubeAuthConfig.K8SCaCert)
	if err != nil {
		return result, err
	}

	customClient := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: tlsConfig,
		},
		CheckRedirect: noRedirect,
	}

	payload := TokenReviewPayload{
		Kind:       "TokenReview",
		APIVersion: "authentication.k8s.io/v1",
		Spec: Spec{
			Token: kubeAuthConfig.K8STokenReviewerJwt,
		},
	}

	payloadJson, err := json.Marshal(payload)
	if err != nil {
		return result, fmt.Errorf("failed to marshal TokenReview payload: %w", err)
	}

	req, err := http.NewRequest(http.MethodPost, validatedURL, bytes.NewBuffer(payloadJson))
	if err != nil {
		return result, fmt.Errorf("failed to create TokenReview request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+kubeAuthConfig.K8STokenReviewerJwt)

	response, err := customClient.Do(req)
	if err != nil {
		return result, fmt.Errorf("TokenReview request failed: %w", err)
	}
	defer response.Body.Close()

	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return result, fmt.Errorf("TokenReview request returned HTTP %d", response.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(response.Body, maxTokenReviewResponseBytes))
	if err != nil {
		return result, fmt.Errorf("failed to read TokenReview response: %w", err)
	}

	if err := json.Unmarshal(body, &result); err != nil {
		return result, fmt.Errorf("failed to decode TokenReview response: %w", err)
	}

	return result, nil
}
