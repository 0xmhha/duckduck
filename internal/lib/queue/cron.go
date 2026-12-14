// SPDX-License-Identifier: AGPL-3.0-only

package queue

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// DefaultOverdueSkipWindow is the QA-22 maximum allowed schedule lateness (30 minutes).
// Any scheduled slot older than 30 minutes is skipped rather than burst-executed.
const DefaultOverdueSkipWindow = 30 * time.Minute

// ErrInvalidCron indicates a malformed 5-field cron expression.
var ErrInvalidCron = errors.New("queue: invalid 5-field cron expression")

// CronSchedule represents a parsed standard 5-field cron schedule:
//
//	minute (0-59)  hour (0-23)  dom (1-31)  month (1-12)  dow (0-6, 7=Sun)
type CronSchedule struct {
	expr    string
	minutes uint64 // bits 0..59
	hours   uint32 // bits 0..23
	dom     uint32 // bits 1..31
	months  uint16 // bits 1..12
	dow     uint8  // bits 0..6 (0 = Sunday)
	domWild bool
	dowWild bool
}

var monthAliases = map[string]int{
	"JAN": 1, "FEB": 2, "MAR": 3, "APR": 4, "MAY": 5, "JUN": 6,
	"JUL": 7, "AUG": 8, "SEP": 9, "OCT": 10, "NOV": 11, "DEC": 12,
}

var dowAliases = map[string]int{
	"SUN": 0, "MON": 1, "TUE": 2, "WED": 3, "THU": 4, "FRI": 5, "SAT": 6,
}

var maxDaysInMonth = [13]int{0, 31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}

// ParseCron parses a standard 5-field cron expression (`minute hour dom month dow`).
func ParseCron(expr string) (*CronSchedule, error) {
	trimmed := strings.TrimSpace(expr)
	fields := strings.Fields(trimmed)
	if len(fields) != 5 {
		return nil, fmt.Errorf("%w: expected 5 fields, got %d (%q)", ErrInvalidCron, len(fields), expr)
	}

	minBits, _, err := parseCronField(fields[0], 0, 59, nil, false)
	if err != nil {
		return nil, fmt.Errorf("%w: minute: %v", ErrInvalidCron, err)
	}
	hourBits, _, err := parseCronField(fields[1], 0, 23, nil, false)
	if err != nil {
		return nil, fmt.Errorf("%w: hour: %v", ErrInvalidCron, err)
	}
	domBits, domWild, err := parseCronField(fields[2], 1, 31, nil, false)
	if err != nil {
		return nil, fmt.Errorf("%w: day-of-month: %v", ErrInvalidCron, err)
	}
	monthBits, _, err := parseCronField(fields[3], 1, 12, monthAliases, false)
	if err != nil {
		return nil, fmt.Errorf("%w: month: %v", ErrInvalidCron, err)
	}
	dowBits, dowWild, err := parseCronField(fields[4], 0, 7, dowAliases, true)
	if err != nil {
		return nil, fmt.Errorf("%w: day-of-week: %v", ErrInvalidCron, err)
	}

	// Reject impossible calendar combinations when DOM is explicitly restricted and DOW is wildcard
	// (e.g., Feb 30/31 -> "0 0 31 2 *").
	if !domWild && dowWild {
		possible := false
		for m := 1; m <= 12; m++ {
			if (monthBits & (1 << uint(m))) == 0 {
				continue
			}
			for d := 1; d <= maxDaysInMonth[m]; d++ {
				if (domBits & (1 << uint(d))) != 0 {
					possible = true
					break
				}
			}
			if possible {
				break
			}
		}
		if !possible {
			return nil, fmt.Errorf("%w: no calendar date can ever satisfy dom=%q month=%q", ErrInvalidCron, fields[2], fields[3])
		}
	}

	return &CronSchedule{
		expr:    trimmed,
		minutes: minBits,
		hours:   uint32(hourBits),
		dom:     uint32(domBits),
		months:  uint16(monthBits),
		dow:     uint8(dowBits),
		domWild: domWild,
		dowWild: dowWild,
	}, nil
}

// String returns the normalized cron expression.
func (s *CronSchedule) String() string {
	if s == nil {
		return ""
	}
	return s.expr
}

// NextFireTime returns the earliest scheduled fire time strictly after `after`,
// preserving `after.Location()`. Returns zero time.Time if no fire occurs within 5 years.
func (s *CronSchedule) NextFireTime(after time.Time) time.Time {
	if s == nil {
		return time.Time{}
	}
	loc := after.Location()
	// Start at the next whole minute strictly after `after`.
	t := after.Truncate(time.Minute).Add(time.Minute)
	limitYear := t.Year() + 5

	for t.Year() <= limitYear {
		// 1. Match month.
		if (s.months & (1 << uint(t.Month()))) == 0 {
			t = time.Date(t.Year(), t.Month()+1, 1, 0, 0, 0, 0, loc)
			continue
		}
		// 2. Match day (standard Vixie cron: if both DOM and DOW are restricted, either matches).
		if !s.dayMatches(t) {
			t = time.Date(t.Year(), t.Month(), t.Day()+1, 0, 0, 0, 0, loc)
			continue
		}
		// 3. Match hour.
		if (s.hours & (1 << uint(t.Hour()))) == 0 {
			t = time.Date(t.Year(), t.Month(), t.Day(), t.Hour()+1, 0, 0, 0, loc)
			continue
		}
		// 4. Match minute.
		if (s.minutes & (1 << uint(t.Minute()))) == 0 {
			t = t.Add(time.Minute)
			continue
		}
		return t
	}
	return time.Time{}
}

func (s *CronSchedule) dayMatches(t time.Time) bool {
	domMatch := (s.dom & (1 << uint(t.Day()))) != 0
	dowMatch := (s.dow & (1 << uint(t.Weekday()))) != 0
	if s.domWild && s.dowWild {
		return true
	}
	if s.domWild {
		return dowMatch
	}
	if s.dowWild {
		return domMatch
	}
	return domMatch || dowMatch
}

// IsOverdue reports whether scheduledAt is older than maxDelay relative to now (default 30m per QA-22).
func IsOverdue(scheduledAt, now time.Time, maxDelay time.Duration) bool {
	if maxDelay <= 0 {
		maxDelay = DefaultOverdueSkipWindow
	}
	return now.Sub(scheduledAt) > maxDelay
}

// SkipOverdue evaluates a single scheduled fire time against `now` using the 30-minute QA-22 overdue rule:
//   - If `scheduledAt` is in the future or within `maxDelay` of `now`, returns (scheduledAt, false).
//   - If `scheduledAt` is overdue by more than `maxDelay`, skips it (no burst catch-up) and returns
//     (s.NextFireTime(now), true).
func (s *CronSchedule) SkipOverdue(scheduledAt, now time.Time, maxDelay time.Duration) (nextFire time.Time, skipped bool) {
	if !IsOverdue(scheduledAt, now, maxDelay) {
		return scheduledAt, false
	}
	return s.NextFireTime(now), true
}

// ResolveDueFire evaluates all missed schedule slots strictly after `lastCheckedAt` up to `now`
// following QA-22 recovery rules:
//   - Never burst-executes multiple missed runs; only the most recent missed slot is considered.
//   - Earlier missed slots are counted in skippedCount.
//   - If the most recent missed slot is overdue by more than maxDelay (default 30m), it is also skipped
//     and shouldFire is false.
func (s *CronSchedule) ResolveDueFire(lastCheckedAt, now time.Time, maxDelay time.Duration) (fireAt time.Time, shouldFire bool, skippedCount int) {
	if s == nil {
		return time.Time{}, false, 0
	}
	if maxDelay <= 0 {
		maxDelay = DefaultOverdueSkipWindow
	}

	var latestDue time.Time
	missed := 0
	cursor := lastCheckedAt
	for {
		next := s.NextFireTime(cursor)
		if next.IsZero() || next.After(now) {
			break
		}
		latestDue = next
		missed++
		cursor = next
	}

	if missed == 0 {
		return time.Time{}, false, 0
	}
	if IsOverdue(latestDue, now, maxDelay) {
		return time.Time{}, false, missed
	}
	// Fire only the most recent slot within the 30m grace window; older missed slots are skipped.
	return latestDue, true, missed - 1
}

func parseCronField(field string, minVal, maxVal int, aliases map[string]int, wrapSunday bool) (uint64, bool, error) {
	if field == "" {
		return 0, false, errors.New("empty field")
	}
	isWild := field == "*"
	var mask uint64

	parts := strings.Split(field, ",")
	for _, part := range parts {
		if part == "" {
			return 0, false, fmt.Errorf("empty list element in %q", field)
		}
		step := 1
		rangePart := part
		if slashIdx := strings.IndexByte(part, '/'); slashIdx >= 0 {
			rangePart = part[:slashIdx]
			stepStr := part[slashIdx+1:]
			if strings.ContainsRune(stepStr, '/') || stepStr == "" {
				return 0, false, fmt.Errorf("invalid step syntax in %q", part)
			}
			parsedStep, err := strconv.Atoi(stepStr)
			if err != nil || parsedStep <= 0 {
				return 0, false, fmt.Errorf("step must be positive integer in %q", part)
			}
			step = parsedStep
		}

		var start, end int
		switch {
		case rangePart == "*":
			start = minVal
			end = maxVal
			if wrapSunday && maxVal == 7 {
				end = 6
			}
		case strings.ContainsRune(rangePart, '-'):
			bounds := strings.Split(rangePart, "-")
			if len(bounds) != 2 {
				return 0, false, fmt.Errorf("invalid range %q", rangePart)
			}
			var err error
			start, err = parseCronAtom(bounds[0], minVal, maxVal, aliases)
			if err != nil {
				return 0, false, err
			}
			end, err = parseCronAtom(bounds[1], minVal, maxVal, aliases)
			if err != nil {
				return 0, false, err
			}
			if start > end {
				return 0, false, fmt.Errorf("range start %d > end %d in %q", start, end, rangePart)
			}
		default:
			v, err := parseCronAtom(rangePart, minVal, maxVal, aliases)
			if err != nil {
				return 0, false, err
			}
			start = v
			if strings.ContainsRune(part, '/') {
				end = maxVal
				if wrapSunday && maxVal == 7 {
					end = 6
				}
			} else {
				end = v
			}
		}

		for v := start; v <= end; v += step {
			bit := v
			if wrapSunday && bit == 7 {
				bit = 0
			}
			mask |= 1 << uint(bit)
		}
	}

	if mask == 0 {
		return 0, false, fmt.Errorf("field %q matched no values", field)
	}
	return mask, isWild, nil
}

func parseCronAtom(tok string, minVal, maxVal int, aliases map[string]int) (int, error) {
	if tok == "" {
		return 0, errors.New("empty value")
	}
	if aliases != nil {
		if v, ok := aliases[strings.ToUpper(tok)]; ok {
			return v, nil
		}
	}
	v, err := strconv.Atoi(tok)
	if err != nil {
		return 0, fmt.Errorf("invalid number %q", tok)
	}
	if v < minVal || v > maxVal {
		return 0, fmt.Errorf("value %d out of range [%d,%d]", v, minVal, maxVal)
	}
	return v, nil
}
