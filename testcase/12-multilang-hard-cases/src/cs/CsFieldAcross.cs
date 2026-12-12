using System;

namespace PlumbCorpus
{
    public class CsFieldAcrossReport
    {
        private string payload = "";

        public void SetPayload()
        {
            this.payload = Environment.GetEnvironmentVariable("NAME");
        }

        public void ShowReport()
        {
            Console.WriteLine(this.payload);
        }
    }

    public static class CsFieldAcross
    {
        public static void Handle()
        {
            var r = new CsFieldAcrossReport();
            r.SetPayload();
            r.ShowReport();
        }
    }
}
