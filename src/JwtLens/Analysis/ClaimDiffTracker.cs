using JwtLens.Configuration;
using JwtLens.Models;
using Microsoft.Extensions.Options;

namespace JwtLens.Analysis;

/// <summary>
/// Tracks consecutive JWT tokens per subject and computes claim diffs.
/// Keeps at most <see cref="JwtLensOptions.MaxStoredEvents"/> subjects, evicting the least recently used.
/// </summary>
public sealed class ClaimDiffTracker
{
    private const int DefaultCapacity = 200;

    private readonly Func<int> _capacity;
    private readonly Dictionary<string, LinkedListNode<(string Subject, Dictionary<string, string> Payload)>> _bySubject = new();
    private readonly LinkedList<(string Subject, Dictionary<string, string> Payload)> _lru = new();
    private readonly object _lock = new();

    /// <summary>
    /// Initializes a tracker that keeps up to 200 subjects.
    /// </summary>
    public ClaimDiffTracker()
        : this(DefaultCapacity)
    {
    }

    /// <summary>
    /// Initializes a tracker that keeps up to <paramref name="capacity"/> subjects.
    /// </summary>
    public ClaimDiffTracker(int capacity)
    {
        _capacity = () => capacity;
    }

    /// <summary>
    /// Initializes a tracker whose capacity follows <see cref="JwtLensOptions.MaxStoredEvents"/>.
    /// </summary>
    public ClaimDiffTracker(IOptionsMonitor<JwtLensOptions> optionsMonitor)
    {
        _capacity = () => optionsMonitor.CurrentValue.MaxStoredEvents;
    }

    /// <summary>Number of subjects currently tracked.</summary>
    public int Count
    {
        get
        {
            lock (_lock)
                return _bySubject.Count;
        }
    }

    /// <summary>
    /// Computes the claim differences between the provided payload and the previously seen
    /// payload for the same subject. Updates the stored payload for future comparisons.
    /// </summary>
    /// <param name="subject">The subject identifier (sub claim, or its hash).</param>
    /// <param name="currentPayload">The current token's payload claims.</param>
    /// <returns>A list of claim diffs, or an empty list if this is the first token for the subject.</returns>
    public List<ClaimDiff> TrackAndDiff(string? subject, Dictionary<string, string> currentPayload)
    {
        if (string.IsNullOrEmpty(subject))
            return [];

        var capacity = Math.Max(0, _capacity());
        var snapshot = new Dictionary<string, string>(currentPayload);
        Dictionary<string, string>? previous = null;

        lock (_lock)
        {
            if (_bySubject.Remove(subject, out var node))
            {
                previous = node.Value.Payload;
                _lru.Remove(node);
            }

            if (capacity > 0)
                _bySubject[subject] = _lru.AddFirst((subject, snapshot));

            while (_bySubject.Count > capacity && _lru.Last is { } last)
            {
                _lru.RemoveLast();
                _bySubject.Remove(last.Value.Subject);
            }
        }

        if (previous is null)
            return [];

        return ComputeDiff(previous, currentPayload);
    }

    /// <summary>
    /// Clears all tracked state.
    /// </summary>
    public void Clear()
    {
        lock (_lock)
        {
            _bySubject.Clear();
            _lru.Clear();
        }
    }

    internal static List<ClaimDiff> ComputeDiff(
        Dictionary<string, string> previous,
        Dictionary<string, string> current)
    {
        var diffs = new List<ClaimDiff>();

        foreach (var (key, oldValue) in previous)
        {
            if (current.TryGetValue(key, out var newValue))
            {
                if (!string.Equals(oldValue, newValue, StringComparison.Ordinal))
                {
                    diffs.Add(new ClaimDiff
                    {
                        ClaimName = key,
                        PreviousValue = oldValue,
                        CurrentValue = newValue,
                        DiffType = ClaimDiffType.Modified
                    });
                }
            }
            else
            {
                diffs.Add(new ClaimDiff
                {
                    ClaimName = key,
                    PreviousValue = oldValue,
                    CurrentValue = null,
                    DiffType = ClaimDiffType.Removed
                });
            }
        }

        foreach (var (key, newValue) in current)
        {
            if (!previous.ContainsKey(key))
            {
                diffs.Add(new ClaimDiff
                {
                    ClaimName = key,
                    PreviousValue = null,
                    CurrentValue = newValue,
                    DiffType = ClaimDiffType.Added
                });
            }
        }

        return diffs;
    }
}
