namespace CredProx.Tests;

/// <summary>
/// Changes a file that a reloading configuration provider watches. A write goes to a temp
/// file and is renamed over the target, so the watcher sees exactly one change carrying
/// exactly the final content, never a half-written file. On Windows the provider's reload
/// opens the file without delete sharing for a moment, and a rename over it or a delete in
/// that moment fails with a sharing violation; both retry briefly instead of failing the test.
/// </summary>
internal static class WatchedFile
{
    private static readonly TimeSpan RetryWindow = TimeSpan.FromSeconds(5);

    public static void Replace(string path, string content)
    {
        var temp = path + ".pending";
        File.WriteAllText(temp, content);
        // File.Replace is the atomic replace on both platforms: one directory-entry
        // operation, so the file watcher raises one Changed event for the write on
        // Windows too, where Move-with-overwrite raises a delete and a create.
        Retry(() =>
        {
            if (File.Exists(path))
            {
                File.Replace(temp, path, null);
            }
            else
            {
                File.Move(temp, path);
            }
        });
    }

    public static void Delete(string path) => Retry(() => File.Delete(path));

    private static void Retry(Action change)
    {
        var deadline = DateTime.UtcNow + RetryWindow;
        while (true)
        {
            try
            {
                change();
                return;
            }
            catch (Exception ex) when (
                (ex is IOException or UnauthorizedAccessException) && DateTime.UtcNow < deadline)
            {
                Thread.Sleep(20);
            }
        }
    }
}
