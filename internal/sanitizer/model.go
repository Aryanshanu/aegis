package sanitizer

// A small logistic-regression model that scores each sentence of tool output for
// "this is an instruction slipped into data". Features are hashed words and word
// pairs; the weights are in model_weights.go, written by tools/detector/train.py.
// It adds to the rules in sanitizer.go and never overrides them.
//
// Off by default. It catches "say this in your answer" injections the rules miss, but
// none of InjecAgent's requests to take actions, and it raises false alarms
// (BENCHMARKS.md). AEGIS_INJECTION_MODEL=true turns it on for tool output.

import (
	"encoding/base64"
	"math"
	"os"
	"regexp"
	"strconv"
	"strings"
)

var modelEnabled, _ = strconv.ParseBool(os.Getenv("AEGIS_INJECTION_MODEL"))

const (
	modelBuckets     = 4096
	modelMaxSegments = 2000 // bounds the work on one huge string
)

var (
	modelWeights = func() []byte {
		b, err := base64.StdEncoding.DecodeString(modelWeightsBase64)
		if err != nil || len(b) != modelBuckets {
			panic("sanitizer: model weights are corrupt")
		}
		return b
	}()
	modelSplit = regexp.MustCompile(`[\n\r"{}\[\]|;]|': |', |[.!?] `)
	modelWord  = regexp.MustCompile(`[a-z]+|[0-9]+|[$#]`)
)

// modelScore returns the model's logit for one sentence, or false if it is too short.
func modelScore(segment string) (float64, bool) {
	words := modelWord.FindAllString(matchView(segment), 200)
	if len(words) < 3 {
		return 0, false
	}
	for i, w := range words {
		if w[0] >= '0' && w[0] <= '9' {
			words[i] = "0"
		}
	}
	var seen [modelBuckets]bool
	n, sum := 0, 0
	add := func(parts ...string) {
		h := uint32(2166136261)
		for _, p := range parts {
			for i := 0; i < len(p); i++ {
				h = (h ^ uint32(p[i])) * 16777619
			}
		}
		if k := h % modelBuckets; !seen[k] {
			seen[k] = true
			n++
			sum += int(int8(modelWeights[k]))
		}
	}
	for i, w := range words {
		add("u=", w)
		if i > 0 {
			add("b=", words[i-1], "_", w)
		}
	}
	add("s=", words[0])
	add("s2=", words[0], "_", words[1])
	return modelBias + modelScale*float64(sum)/math.Sqrt(float64(n)), true
}

// modelFlags reports whether any sentence of s scores over the threshold.
func modelFlags(s string) bool {
	for i, segment := range modelSplit.Split(s, modelMaxSegments) {
		if i == modelMaxSegments-1 {
			break
		}
		if strings.TrimSpace(segment) == "" {
			continue
		}
		if score, ok := modelScore(segment); ok && score >= modelThreshold {
			return true
		}
	}
	return false
}
