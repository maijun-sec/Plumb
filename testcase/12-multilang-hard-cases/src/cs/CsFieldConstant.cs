using System;

namespace PlumbCorpus
{
    public class CsFieldConstantReport
    {
        private string payload = "";

        public void SetPayload()
        {
            this.payload = "safe";
        }

        public void ShowReport()
        {
            Console.WriteLine(this.payload);
        }
    }
}
